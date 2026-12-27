# Private staging kit

Document revision: rev.2 | Edition: 0.1.0 (development documentation) | Last edited: 2026-12-26T16:49:16+00:00

Runs `relayd`, its own PostgreSQL and a verifying receiver on one host with synthetic events. The containers share an internal network with no host port and no route out. Needs Docker Compose, Python 3 and Go; nothing is downloaded by the kit.

```sh
docker build -f server/Containerfile -t relayd:staging .
python3 tests/staging/stage.py DIRECTORY init --image relayd:staging
python3 tests/staging/stage.py DIRECTORY up
python3 tests/staging/trial.py DIRECTORY   # about ten minutes
python3 tests/staging/stage.py DIRECTORY status
python3 tests/staging/stage.py DIRECTORY down
```

`upgrade --image IMAGE` brings an older trial to the current schema version and keeps its data.

`init` creates the directory and generates every key and password in it. `down` removes the project's containers, network, volumes and that directory. The image is yours to remove.

The trial deletes the synthetic events between steps. It stops if the host has under 4 GB of memory available, a root disk 80% full, or any unhealthy container. Results depend on the CPU limits in `compose.yaml` and on what else the host is doing; they are not a capacity claim.
