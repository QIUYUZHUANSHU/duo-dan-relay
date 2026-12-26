"""Authenticated HTTPS/WSS relay: /muse/* -> muse.ai, /noise -> hatch.metaaivm.com/v1/noise.
Deploy on Render free web service. Env: RELAY_KEY (required), PORT.
Only these two upstreams; X-Relay-Key required on every request.
"""
import asyncio
import hmac
import os

import aiohttp
from aiohttp import web

RELAY_KEY = os.environ.get("RELAY_KEY", "")
MUSE_UPSTREAM = os.environ.get("MUSE_UPSTREAM", "https://muse.ai")
NOISE_UPSTREAM = os.environ.get("NOISE_UPSTREAM", "wss://hatch.metaaivm.com/v1/noise")
HOP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding",
       "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate",
       "x-relay-key", "accept-encoding"}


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


app = web.Application(client_max_size=64 * 1024 * 1024)
app.router.add_get("/healthz", health)
app.router.add_route("*", "/muse/{path:.*}", proxy_http)
app.router.add_get("/noise", proxy_ws)

if __name__ == "__main__":
    web.run_app(app, host="0.0.0.0", port=int(os.environ.get("PORT", "10000")))
