# Running BurrowScope in a container

The image holds only the BurrowScope binary and CA certificates. There is no
shell or package manager. It runs as a non-root user and writes nothing to
disk.

## Build

```sh
make docker            # burrowscope:<version> and burrowscope:latest, for this machine
make docker-images     # Intel and Arm (linux/amd64, linux/arm64) in one image,
                       # as dist/burrowscope-<version>.oci.tar
```

`docker-images` cross-compiles, so it needs no emulation. Load its archive
with `docker load -i` (Docker's containerd image store loads both
platforms), or push it to a registry with a tool such as skopeo or crane.

## Run

```sh
docker run --rm --name burrowscope \
  -p 127.0.0.1:7600:7600 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --memory 2g \
  burrowscope:latest
```

Then get your private link from the log and open it on the same machine:

```sh
docker logs burrowscope 2>&1 | grep token=
```

Or use `compose.yaml` (same settings): `docker compose up -d`, then
`docker compose logs burrowscope | grep token=`.

What the flags do:

| Flag | Why |
|---|---|
| `-p 127.0.0.1:7600:7600` | Only this machine can reach BurrowScope. **Don't** publish it on all interfaces: the free edition has no login beyond the private link, over plain HTTP. Keep the host port the same as the container port (7600), or the page is refused. |
| `--read-only` | Nothing in the container can be changed. BurrowScope needs no writable files. |
| `--cap-drop ALL` | No Linux capabilities. |
| `--security-opt no-new-privileges` | Nothing can gain privileges. |
| `--pids-limit`, `--memory` | Caps in case of a runaway or a hostile scan file. A large scan needs a few hundred MB; 2 GB leaves room. |

To use another port, change both sides and the address:
`-p 127.0.0.1:8080:8080 burrowscope:latest -addr 127.0.0.1:8080`.

## Notes

- The weekly update check is off. To turn it on, add `-update-check` to the
  command (the image keeps no preferences, so the box in Help & feedback
  can't be ticked). It asks downloads.burrowscope.com for the latest version
  number once a week, and once at each start.

- The image starts BurrowScope with `-container` (and sets
  `BURROWSCOPE_CONTAINER=1`, which that flag requires). It listens on the
  container's own network at the `-addr` port (7600 unless you give one:
  unlike the desktop's random port, it has to be fixed to be published)
  and doesn't open a browser. Outside a container the flag is refused.
- **Don't** use `--network host`: the container then listens on the host's
  own interfaces, the whole LAN included.
- vCenters with a publicly trusted certificate verify against the bundled
  CA certificates. A self-signed certificate is checked and pinned in the
  app, as on the desktop. Recent and the theme are kept in your browser
  (the port is fixed, so they last); a trusted
  certificate is kept in memory until the container stops, so you confirm
  it again after a restart.
- Saved scans and exports download through your browser, so nothing needs
  a volume.
- Anyone who can run `docker logs` can read the private link. On most
  systems that is root and the `docker` group.
- Stop it with `docker stop burrowscope`.
