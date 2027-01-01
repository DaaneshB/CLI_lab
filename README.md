# labctl

Start a vulnerable web app in Docker with one command, attack it, and stop it
with one command. For practicing security at home.

```bash
labctl up juice-shop        # start a target
labctl attack juice-shop    # send attacks at it
labctl down juice-shop      # stop it
```

Not installed yet? Start at [Set up](#set-up).

| I want to | Go to |
|---|---|
| install it | [Set up](#set-up) |
| run a target | [Use it](#use-it) |
| see traffic in the SIEM | [See the traffic](#see-the-traffic) |
| know what a target can reach | [Safety](#safety) |
| change the code | [DOCUMENTATION.md](DOCUMENTATION.md) |

**Status: v0.1 (MVP).** It starts and stops targets, attacks them, and feeds an
access log to the SIEM. [What is missing](#not-in-v01) is at the end.

## Set up

**You need:**

- Python 3.10 or newer
- Git
- [Docker](https://docs.docker.com/get-docker/), running, and usable without
  `sudo`. On Windows and macOS that is Docker Desktop.

**Windows (PowerShell):**

1. Get the code and install it:

   ```powershell
   git clone https://github.com/DaaneshB/CLI_lab
   cd CLI_lab
   py -3 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -e ".[dev]"
   ```

2. Start Docker Desktop.
3. Check that it works: `labctl up juice-shop`

If PowerShell says that running scripts is disabled, run this once, then
activate again:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

**Linux or macOS:**

1. Get the code and install it:

   ```bash
   git clone https://github.com/DaaneshB/CLI_lab
   cd CLI_lab
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e ".[dev]"
   ```

2. On macOS, start Docker Desktop.
3. Check that it works: `labctl up juice-shop`

**In every new terminal**, run the `cd` line and the activation line again.

**Is this folder inside the [SIEM](https://github.com/DaaneshB/SIEM)'s?** Its
`scripts\setup-venvs.ps1` sets up all three projects at once.

**Rather not install it?** Run `pip install -r requirements.txt`, then
`python -m labctl.cli <command>` from this folder.

## Use it

1. See the targets: `labctl list`
2. Start one: `labctl up juice-shop`

   The first start downloads the image. That can take minutes and prints
   nothing until it is done.
3. Attack it: `labctl attack juice-shop`
4. Stop it: `labctl down juice-shop`

| While it runs | |
|---|---|
| `labctl status` | what is running, where it is bound, whether it is contained |
| `labctl logs juice-shop` | everything the container has written |
| `labctl watch` | push the access log to the SIEM as it grows, until Ctrl+C |
| `labctl down --all` | stop everything named `labctl-`, asking about strangers |

## See the traffic

`labctl watch` sends each request to the SIEM, and the SIEM's dashboard shows
it. labctl has no dashboard of its own.

1. Start the [SIEM](https://github.com/DaaneshB/SIEM)'s collector and
   dashboard. Its README says how. This step is optional: without the SIEM,
   `watch` prints each request and says that nothing is being sent.
2. In terminal 1, in this folder with the environment active:
   `labctl watch`
3. In terminal 2, the same way:
   `python tools/lab_traffic_simulator.py`
4. With the SIEM running, open <http://127.0.0.1:5100>.

`watch` prints one line for each request, with the attack class if it is one.

**Why a simulator?** A target started with `labctl up` keeps its log inside its
container, so `watch` does not see it. For now the simulator writes the log. It
needs no Docker and sends nothing over the network. labctl's classifier
recognises every attack it writes.

<details>
<summary>Options for <code>watch</code> and the simulator</summary>

**`watch`**

- It starts with what is written from then on. `--from-start` reads the whole
  log.
- It reads the combined log format: what Apache, nginx and DVWA write.
- It sends to the collector on `127.0.0.1:5140`.

**Simulator**

| Flag | Meaning |
|---|---|
| `--rate` | requests per second |
| `--duration` | seconds; 0 runs until Ctrl+C |
| `--attack-ratio` | share of requests that are attacks |
| `--seed` | makes a run repeatable |
| `--log-file` | another log path |

Its made-up senders use RFC 5737 documentation addresses.

**Both** use `labctl/data/lab-access.log`, unless `LABCTL_ACCESS_LOG` names
another file.

</details>

## Add a target

1. Open `labctl/data/catalog.yaml`.
2. Add an entry. No code changes are needed:

   ```yaml
   targets:
     - name: my-target
       image: some/vulnerable-image
       description: "What it is and why it's useful to practice against"
       ports:
         80: 8081   # container_port: host_port
       notes: "Any login creds or first-run steps"
   ```

3. Start it: `labctl up my-target`

## Safety

**These apps are vulnerable on purpose.** labctl puts a fence around each one.
It is a fence around a web app, not a sandbox for malware.

- **Only this machine can reach a target.** Ports bind `127.0.0.1` only, and no
  option changes that. If the lab runs on a VM, use an SSH tunnel:
  `ssh -L 3000:127.0.0.1:3000 <vm>`.
- **A target cannot call out.** Each one is alone on its own network: no
  internet, no other target, no name resolution, no raw sockets. `up` checks
  that, and stops the target if it is not so.
- **A target can still reach the machine Docker runs on.** That means services
  there that listen on every interface, and ports that other containers publish
  on every interface. On Linux that machine is your host, so keep both on
  `127.0.0.1`. On Docker Desktop it is Docker's own virtual machine.

### If `status` shows a problem

| `labctl status` says | Meaning | Do this |
|---|---|---|
| `EXPOSED` | an older version started it, and it is on every interface | `labctl down` it, then `labctl up` it |
| `NOT CONTAINED` | an older version started it, and it is on Docker's shared network | `labctl down` it, then `labctl up` it |

`status` and `down` ask Docker, not the catalog, so a catalog mistake never
keeps a target running:

- **Entry removed from the catalog:** the container is still listed.
- **Image not in the catalog either:** `down` asks before it stops the
  container. `--yes` answers for you.
- **Catalog cannot be read:** both still work, and `down` asks about each
  container.

## Run the tests

```bash
pytest
ruff check .
```

- **They need no Docker.** They use a stand-in, `tests/fake_docker.py`, so they
  cannot show that your Docker works. `labctl up juice-shop` shows that.
- **They also check the attacks against the IPS's own matcher**, when the IPS
  checkout is beside this one and `ipsd` is built.

## Not in v0.1

- Findings and notes for each target and session
- Targets in virtual machines (VirtualBox/libvirt), not just Docker
- A recon and scan runner, for example to store `nmap` output for a target over
  time
