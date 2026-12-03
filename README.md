# World Tivi for Umbrel (and other home servers)

World Tivi is an IPTV player. This is its free edition for a home server: the web app and a stream proxy in one small
Docker image (about 14 MB, amd64 and arm64).

- **The web app** at `/`: open it from any browser on your network.
- **A stream proxy** built in. A browser can't read hosts that send no CORS headers and can't send `Referer`,
  `Origin` or `User-Agent`; the proxy does that for the app, so those channels play too. Nothing to set up.
- **Sharing the proxy** (optional, off by default): a second port with an API key, for World Tivi in other browsers.

World Tivi ships no channels of its own. You bring your own playlist. Only watch streams you are allowed to watch.

## Run it

```sh
docker run -d --name worldtivi -p 8726:8080 -p 8727:8788 -e SHARE_PORT=8727 \
  -v worldtivi-data:/data ghcr.io/ptrinh/worldtivi-umbrel:latest
```

Then open `http://<your server>:8726`. Put it behind your server's login (Umbrel does this for you): the app
listener has no login of its own.

| Setting | Default | What it does |
|---|---|---|
| `LISTEN` | `:8080` | The web app and its own proxy (`/sp`). |
| `SHARE_LISTEN` | `:8788` | The shared proxy. |
| `SHARE_PORT` | the port of `SHARE_LISTEN` | The published port of the shared proxy, as the app shows it. |
| `DATA_DIR` | `/data` | Holds `share.json`: whether sharing is on, and its API key. |
| `MAX_STREAMS` | `16` | Requests through the proxy at once. |
| `ALLOW_PRIVATE` | off | `1`: the app's own proxy may also fetch private addresses (a tuner or playlist server on your home network). Never applies to the shared proxy. |
| `DEBUG` | off | `1`: one log line per proxied request (host, path, status; never the query). |

## The stream proxy

The app's own proxy (`/sp` on the app's address) answers the app's page only: a request needs the `x-wt-app` header,
which another website can't send, and browsers also say where a request comes from (`Sec-Fetch-Site`).

Both proxies:

- fetch only public `http(s)` addresses. Localhost, private, link-local and CGNAT addresses and `*.local` /
  `*.internal` / `*.lan` names are refused. The check is made on the IP actually dialled, after DNS, on every
  redirect;
- stream bodies through without buffering, pass `Range`, and cache nothing;
- send answers that are inert in a browser (`Content-Security-Policy: sandbox`, `nosniff`).

### Sharing it

In the app: **Settings ▸ Network ▸ Stream proxy ▸ Share on your network**. The shared port then answers, with the
API key the app shows. Until then it answers `403` to everything.

In World Tivi somewhere else, choose **Your Cloudflare Worker** in the same setting and enter the address and the
key (the shared proxy speaks the same protocol as World Tivi's Worker):

```
GET|HEAD|POST /?url=<encoded URL>     x-wt-key: <API key>
                                      x-wt-h: {"Referer":"https://site/"}   (optional upstream headers)
GET /ping                             x-wt-key: <API key>   →  {"ok":true}
```

- Anyone who has the key can use your server as a proxy. **Make a new API key** in the app replaces it.
- A page opened with `https://` (the hosted World Tivi web app) can only call an `https://` address. Put your own
  HTTPS address in front of the shared port (a reverse proxy, Tailscale Serve, a Cloudflare Tunnel).
- The shared proxy never reaches private addresses, whatever `ALLOW_PRIVATE` says.

## What is in this repository

- `server/`: the server (Go, standard library only). `go test ./...` runs its tests.
- `web/`: the World Tivi web app, prebuilt and minified. Its source is not part of this repository.
- `assets/`: the icon and screenshots for app stores.
- `Dockerfile`, `.github/workflows/image.yml`: the image, built and tested by GitHub Actions and published to
  `ghcr.io/ptrinh/worldtivi-umbrel` when a `v*` tag is pushed.

The web app includes these open-source libraries: [hls.js](https://github.com/video-dev/hls.js) (Apache-2.0),
[mpegts.js](https://github.com/xqq/mpegts.js) (Apache-2.0), [pako](https://github.com/nodeca/pako) (MIT and Zlib)
and [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT). Their licences are listed in the app
under Settings ▸ System ▸ About.

## Licence

The server and everything else outside `web/` is under the [MIT licence](LICENSE). The web app in `web/` is
© Phil Trinh, all rights reserved: free to use and to redistribute unmodified with this image, see
[web/LICENSE](web/LICENSE).

The TV, phone and desktop apps are at https://worldtivi.vercel.app.
