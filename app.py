"""Authenticated HTTPS/WSS relay + phone broker: /muse/* -> muse.ai, /noise -> hatch.metaaivm.com/v1/noise.
Deploy on Render free web service. Env: RELAY_KEY (required), PORT.
Only these two upstreams; X-Relay-Key required on every request.
"""
import asyncio
import time
import hmac
import os

import aiohttp
from aiohttp import web

RELAY_KEY = os.environ.get("RELAY_KEY", "")
MUSE_UPSTREAM = os.environ.get("MUSE_UPSTREAM", "https://muse.ai")
NOISE_UPSTREAM = os.environ.get("NOISE_UPSTREAM", "wss://hatch.metaaivm.com/v1/noise")
HOP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding",
       "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate",
       "x-relay-key", "accept-encoding",
       # aiohttp 已自动解压上游 body，content-encoding 不能再转发，
       # 否则客户端对明文 body 二次 gzip 解码报错
       "content-encoding"}


def authorized(req):
    return bool(RELAY_KEY) and hmac.compare_digest(req.headers.get("X-Relay-Key", ""), RELAY_KEY)


async def health(req):
    return web.json_response({"ok": True, "relay": "duo-dan"})


async def proxy_http(req):
    if not authorized(req):
        return web.Response(status=401, text="unauthorized")
    path = req.match_info["path"]
    url = f"{MUSE_UPSTREAM}/{path}"
    if req.query_string:
        url += "?" + req.query_string
    headers = {k: v for k, v in req.headers.items() if k.lower() not in HOP}
    body = await req.read()
    timeout = aiohttp.ClientTimeout(total=None, sock_connect=20, sock_read=300)
    async with aiohttp.ClientSession(timeout=timeout, trust_env=True) as s:
        async with s.request(req.method, url, headers=headers, data=body or None,
                             allow_redirects=False) as up:
            resp = web.StreamResponse(status=up.status)
            for k, v in up.headers.items():
                lk = k.lower()
                if lk in HOP or lk == "set-cookie":
                    continue
                resp.headers[k] = v
            for c in up.headers.getall("Set-Cookie", []):
                # rewrite cookie domain to relay host so gateway jar keeps rotation
                parts = [p for p in c.split(";") if not p.strip().lower().startswith("domain=")]
                resp.headers.add("Set-Cookie", ";".join(parts))
            await resp.prepare(req)
            async for chunk in up.content.iter_chunked(65536):
                await resp.write(chunk)
            await resp.write_eof()
            return resp


async def proxy_ws(req):
    if not authorized(req):
        return web.Response(status=401, text="unauthorized")
    url = NOISE_UPSTREAM
    if req.query_string:
        url += "?" + req.query_string
    ws_server = web.WebSocketResponse(heartbeat=20)
    await ws_server.prepare(req)
    headers = {k: v for k, v in req.headers.items()
               if k.lower() not in HOP and not k.lower().startswith("sec-websocket")}
    async with aiohttp.ClientSession(trust_env=True) as s:
        async with s.ws_connect(url, headers=headers, heartbeat=20) as ws_client:
            async def pump(src, dst):
                async for msg in src:
                    if msg.type == aiohttp.WSMsgType.BINARY:
                        await dst.send_bytes(msg.data)
                    elif msg.type == aiohttp.WSMsgType.TEXT:
                        await dst.send_str(msg.data)
                    elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.ERROR):
                        break
                await dst.close()
            await asyncio.gather(pump(ws_server, ws_client), pump(ws_client, ws_server),
                                 return_exceptions=True)
    return ws_server


TUNNEL_ALLOW = {h.strip() for h in os.environ.get(
    "TUNNEL_ALLOW", "gemini.google.com,claude.ai").split(",") if h.strip()}


async def proxy_tunnel(req):
    """原始 TCP 隧道（WSS 承载）：本地 CONNECT 代理经此拨白名单 host:443，
    TLS 端到端不破。给 VM 出口被掐域名的上游用（如 gemini.google.com）。"""
    if not authorized(req):
        return web.Response(status=401, text="unauthorized")
    host = req.query.get("host", "")
    try:
        port = int(req.query.get("port", "443"))
    except ValueError:
        return web.Response(status=400, text="bad port")
    if host not in TUNNEL_ALLOW or port != 443:
        return web.Response(status=403, text="host not allowed")
    ws = web.WebSocketResponse(heartbeat=20, max_msg_size=0)
    await ws.prepare(req)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=20)
    except Exception as e:
        await ws.close(code=1011, message=str(e)[:100].encode())
        return ws

    async def ws_to_tcp():
        try:
            async for msg in ws:
                if msg.type == aiohttp.WSMsgType.BINARY:
                    writer.write(msg.data)
                    await writer.drain()
                elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.ERROR):
                    break
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def tcp_to_ws():
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                await ws.send_bytes(data)
        except Exception:
            pass
        finally:
            try:
                await ws.close()
            except Exception:
                pass

    await asyncio.gather(ws_to_tcp(), tcp_to_ws(), return_exceptions=True)
    return ws


app = web.Application(client_max_size=64 * 1024 * 1024)
app.router.add_get("/healthz", health)
app.router.add_route("*", "/muse/{path:.*}", proxy_http)
app.router.add_get("/noise", proxy_ws)
app.router.add_get("/tunnel", proxy_tunnel)

# ---- phone broker (/phone/*) merged from app_phone.py ----
QUEUE = []          # [{id, memberKey, title, instruction, timeoutSecs, status, executorId, claimedAt, lastHeartbeat}]
EVENTS = []         # [{seq, kind, ...}] 空间拉取后 ack 清理
SEQ = [0]
EXECUTOR = {"executorId": "", "lastSeenAt": None}


def emit(kind, **kw):
    SEQ[0] += 1
    EVENTS.append({"seq": SEQ[0], "kind": kind, "ts": time.time(), **kw})


def need_auth(req):
    return None if authorized(req) else web.json_response(
        {"ok": False, "error": "unauthorized"}, status=401)


async def enqueue(req):
    """空间服务端推任务（幂等：同 id 已存在则更新状态）。"""
    if (r := need_auth(req)):
        return r
    body = await req.json()
    for t in body.get("tasks", []):
        old = next((q for q in QUEUE if q["id"] == t["id"]), None)
        if old:
            if old["status"] in ("queued",) and t.get("status") == "cancelled":
                old["status"] = "cancelled"
            continue
        QUEUE.append({**t, "status": t.get("status", "queued"),
                      "executorId": "", "claimedAt": None, "lastHeartbeat": None})
    return web.json_response({"ok": True, "queued": len(
        [q for q in QUEUE if q["status"] == "queued"])})


async def claim(req):
    if (r := need_auth(req)):
        return r
    body = await req.json()
    EXECUTOR.update(executorId=body.get("executorId", ""),
                    lastSeenAt=time.time())
    running = next((q for q in QUEUE if q["status"] == "running"), None)
    if running:
        return web.json_response({"ok": True, "reason": "busy",
                                  "holder": running["memberKey"],
                                  "taskId": running["id"]})
    head = next((q for q in QUEUE if q["status"] == "queued"), None)
    if not head:
        return web.json_response({"ok": True, "reason": "empty"})
    if head["memberKey"] != body.get("memberKey"):
        return web.json_response({"ok": True, "reason": "not_head",
                                  "headMemberKey": head["memberKey"]})
    head.update(status="running", executorId=body.get("executorId", ""),
                claimedAt=time.time(), lastHeartbeat=time.time())
    emit("claimed", taskId=head["id"], memberKey=head["memberKey"],
         secret=body.get("secret", ""), executorId=head["executorId"])
    return web.json_response({"ok": True, "task": head})


async def heartbeat(req):
    if (r := need_auth(req)):
        return r
    body = await req.json()
    EXECUTOR.update(executorId=body.get("executorId", ""),
                    lastSeenAt=time.time())
    task = next((q for q in QUEUE if q["id"] == body.get("taskId")), None)
    if not task:
        return web.json_response({"ok": False, "status": "failed",
                                  "error": "unknown task"})
    task["lastHeartbeat"] = time.time()
    emit("heartbeat", taskId=task["id"], memberKey=body.get("memberKey"),
         secret=body.get("secret", ""))
    return web.json_response({"ok": True, "status": task["status"]})


async def progress(req):
    if (r := need_auth(req)):
        return r
    body = await req.json()
    EXECUTOR["lastSeenAt"] = time.time()
    emit("progress", memberKey=body.get("memberKey"),
         secret=body.get("secret", ""),
         executorTaskId=body.get("executorTaskId"),
         text=body.get("text", ""), status=body.get("status", "running"))
    return web.json_response({"ok": True})


async def finish(req, kind):
    if (r := need_auth(req)):
        return r
    body = await req.json()
    task = next((q for q in QUEUE if q["id"] == body.get("taskId")), None)
    if task:
        task["status"] = "done" if kind == "complete" else "failed"
    emit(kind, taskId=body.get("taskId"), memberKey=body.get("memberKey"),
         secret=body.get("secret", ""),
         resultText=body.get("resultText", ""), error=body.get("error", ""))
    return web.json_response({"ok": True})


async def pull(req):
    """空间服务端拉事件：?since=<seq>，返回事件 + 执行器心跳 + broker 队列快照。"""
    if (r := need_auth(req)):
        return r
    since = int(req.query.get("since", 0))
    return web.json_response({
        "ok": True, "executor": EXECUTOR,
        "events": [e for e in EVENTS if e["seq"] > since],
        "queue": QUEUE, "seq": SEQ[0]})


async def ack(req):
    if (r := need_auth(req)):
        return r
    upto = int((await req.json()).get("upto", 0))
    EVENTS[:] = [e for e in EVENTS if e["seq"] > upto]
    QUEUE[:] = [q for q in QUEUE
                 if q["status"] in ("queued", "running") or q["id"] > upto]
    return web.json_response({"ok": True})


app.router.add_post("/phone/enqueue", enqueue)
app.router.add_post("/phone/claim", claim)
app.router.add_post("/phone/heartbeat", heartbeat)
app.router.add_post("/phone/progress", progress)
app.router.add_post("/phone/complete", lambda r: finish(r, "complete"))
app.router.add_post("/phone/fail", lambda r: finish(r, "fail"))
app.router.add_get("/phone/pull", pull)
app.router.add_post("/phone/ack", ack)

if __name__ == "__main__":
    web.run_app(app, host="0.0.0.0", port=int(os.environ.get("PORT", "10000")))
