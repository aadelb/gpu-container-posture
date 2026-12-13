# gpu-container-posture

A GPU container host is a strange hybrid: a machine that is simultaneously a
hypervisor-class server (privileged device drivers, host-wide `/dev` access,
shared VRAM), a multi-tenant workload platform (Docker with the NVIDIA
Container Toolkit), and a system whose security boundary has been deliberately
pierced in several places so that containers can reach the GPUs. General-purpose
Docker auditors stop at the daemon; host hardening baselines ignore the toolkit.
`gpu-posture` is a small, read-only checker that bridges the two: it reviews the
NVIDIA Container Toolkit version against known container-escape advisories,
inspects the runtime configuration and Docker daemon exposure, walks the running
containers for the patterns that turn a compromised container into a host
compromise, and reports GPU-level sharing (MIG, other users' processes). It
never changes the system, and the basic checks never need root — anything a
non-root account cannot read is reported as `unknown` rather than failing.

## What it checks and measures

**Toolkit version against bundled advisories** (`toolkit-version`)
The installed `nvidia-container-toolkit` version is detected via
`nvidia-ctk --version`, `nvidia-container-cli --version`, `dpkg-query` or
`rpm -q` (whichever answers first) and compared with the bundled advisory list
using `packaging.version` semantics. `gpu-posture advisories` lists the bundled
data with its sources.

**Runtime configuration** (`toolkit-no-cgroups`, `toolkit-cuda-compat-libs`,
`toolkit-ldconfig-path`, `cdi-specs`, `docker-default-runtime`)
`/etc/nvidia-container-runtime/config.toml` is reviewed for `no-cgroups = true`
(device cgroup scoping disabled — every container that requests any device gets
them all), `allow-cuda-compat-libs-from-container = true` (containers may mount
CUDA compatibility libraries onto the host) and a non-stock `ldconfig` path (an
attacker-controlled path influences host library loading). CDI spec files under
`/etc/cdi` or `/var/run/cdi` are counted — CDI is the narrower, nameable device
mode. `/etc/docker/daemon.json` is checked for a `default-runtime` of `nvidia`.

**Docker daemon exposure** (`docker-group-members`, `docker-socket-permissions`,
`docker-tcp-listener`, `docker-userns-remap`, `docker-rootless`,
`docker-no-new-privileges`)
Members of the `docker` group (root-equivalent), mode/owner of
`/var/run/docker.sock`, TCP listeners in `daemon.json` `hosts` without
`tlsverify`, and the presence of user-namespace remapping, rootless mode and a
`no-new-privileges` default.

**Running containers** (`container-*`; needs Docker API access — root or the
docker group, otherwise reported `unknown`)
For each running container, via `docker ps -q` + `docker inspect`: `--privileged`,
host PID/IPC/network namespaces, a bind-mounted `docker.sock`, mounts of host
`/` or `/etc`, `CapAdd: SYS_ADMIN`, `NVIDIA_VISIBLE_DEVICES=all`, unpinned
images (a floating tag such as `latest`, or no digest), and running as root.

**GPU host** (`gpu-driver`, `gpu-persistence-mode`, `gpu-mig-mode`,
`gpu-process-isolation`)
Driver version from `nvidia-smi` (reported only), persistence mode, MIG
partitioning, and whether compute processes owned by *other* users are visible
on the GPU (a signal that tenants share device memory).

Every finding carries a severity (`high` / `medium` / `low` / `info`), a status
(`pass` / `fail` / `unknown`), evidence and a remediation. `--fail-on
high|medium|low` sets the exit-code threshold: exit `0` below it, `1` when any
failure is at or above it, `2` on internal error. Unknowns never fail the run.

## Install

```console
$ python3 -m venv .venv && . .venv/bin/activate
$ pip install .
$ gpu-posture --version
```

Requires Python 3.11+ and Linux. Dependencies: `rich`, `PyYAML`, `packaging`.

## Quick start

```console
$ gpu-posture check                    # table for humans
$ gpu-posture check --format json      # JSON for automation
$ gpu-posture check --fail-on medium   # exit 1 on medium and above
$ gpu-posture advisories               # list the bundled advisory data
```

The block below is the real output of the checker run over the bundled
weak-host example (`tests/fixtures/weak_host`, a recorded probe set: toolkit
1.15.1, world-writable socket, TCP daemon without TLS, a privileged trainer
container). Reproduce it from a checkout with:

```console
$ COLUMNS=100 python -c "
from pathlib import Path
from gpu_posture.cli import run_checks_command
from tests.fake_host import FakeHostView
raise SystemExit(run_checks_command(
    FakeHostView(Path('tests/fixtures/weak_host')), 'table', 'low'))"
```

```text
gpu-posture: GPU container host posture                                                             
                                                                                                    
  check                           severity   status   detail                                        
 ────────────────────────────────────────────────────────────────────────────────────────────────── 
  container-docker-socket-mount   high       fail     1 of 2 running container(s) mount the Docker  
                                                      socket                                        
                                                      gpu-trainer (/var/run/docker.sock ->          
                                                      /var/run/docker.sock)                         
                                                      remediation: do not bind-mount docker.sock    
                                                      into containers; it is root-equivalent        
  container-host-etc-mounts       high       fail     1 of 2 running container(s) mount host root   
                                                      or /etc                                       
                                                      gpu-trainer (/etc -> /host-etc)               
                                                      remediation: bind-mount only the specific     
                                                      files a container needs, never / or /etc      
  container-host-namespaces       high       fail     2 of 2 running container(s) share host        
                                                      namespaces                                    
                                                      gpu-trainer (host PID namespace); notebook    
                                                      (host IPC namespace, host network namespace)  
                                                      remediation: remove pid:host, ipc:host and    
                                                      network_mode: host unless the workload        
                                                      demands them                                  
  container-privileged            high       fail     1 of 2 running container(s) run in            
                                                      privileged mode                               
                                                      gpu-trainer (full device and kernel access    
                                                      via --privileged)                             
                                                      remediation: drop --privileged and grant      
                                                      only the capabilities and device access       
                                                      actually needed                               
  container-sysadmin-capability   high       fail     1 of 2 running container(s) add the           
                                                      SYS_ADMIN capability                          
                                                      gpu-trainer (CapAdd includes SYS_ADMIN)       
                                                      remediation: remove SYS_ADMIN from CapAdd;    
                                                      it enables mount, namespace and ptrace        
                                                      operations                                    
  docker-socket-permissions       high       fail     /var/run/docker.sock is world-accessible      
                                                      mode 0666 (world bits set); any local         
                                                      account can drive the Docker API              
                                                      remediation: chmod 0660 /var/run/docker.sock  
                                                      and keep it owned root:docker                 
  docker-tcp-listener             high       fail     Docker daemon listens on TCP without          
                                                      verified client certificates                  
                                                      hosts: tcp://0.0.0.0:2375; tlsverify is not   
                                                      enabled — an unauthenticated Docker API is a  
                                                      one-step host takeover                        
                                                      remediation: remove tcp:// hosts, or set      
                                                      tlsverify with a CA and per-client            
                                                      certificates                                  
  toolkit-version                 high       fail     nvidia-container-toolkit 1.15.1 is affected   
                                                      by 3 bundled advisories                       
                                                      CVE-2024-0132 (Container escape via           
                                                      time-of-check/time-of-use (TOCTOU) race when  
                                                      mounting container directories; fixed in      
                                                      1.16.2, affected < 1.16.2); CVE-2025-23359    
                                                      (Container escape; incomplete fix for         
                                                      CVE-2024-0132; fixed in 1.17.4, affected <    
                                                      1.17.4); CVE-2025-23266 (Container escape     
                                                      via control of the hook execution             
                                                      environment; fixed in 1.17.8, affected <      
                                                      1.17.8)                                       
                                                      remediation: upgrade                          
                                                      nvidia-container-toolkit to 1.17.8 or later,  
                                                      then restart the container runtime so every   
                                                      hook picks up the new binaries                
  container-all-gpus              medium     fail     1 of 2 running container(s) request every     
                                                      GPU (NVIDIA_VISIBLE_DEVICES=all)              
                                                      gpu-trainer (NVIDIA_VISIBLE_DEVICES=all on    
                                                      image nvidia/cuda:12.4.1-base-ubuntu22.04)    
                                                      remediation: pin NVIDIA_VISIBLE_DEVICES to    
                                                      the devices the workload needs, or use CDI    
                                                      device names                                  
  container-root-user             medium     fail     1 of 2 running container(s) run as root       
                                                      gpu-trainer (User '' resolves to uid 0)       
                                                      remediation: set a non-root User in the       
                                                      image or --user on docker run               
  docker-default-runtime          medium     fail     default container runtime is 'nvidia'         
                                                      every container is created through the        
                                                      NVIDIA runtime and its injection hooks, even  
                                                      workloads that need no GPU                    
                                                      remediation: keep runc as default-runtime     
                                                      and opt in per service (docker run --runtime  
                                                      nvidia, or runtime: nvidia in compose)        
  docker-group-members            medium     fail     2 account(s) hold root-equivalent docker      
                                                      group membership                              
                                                      docker group members: alice, bob —            
                                                      membership of the docker group is            
                                                      root-equivalent: it grants unrestricted       
                                                      access to the Docker API and to every host    
                                                      file via bind mounts                          
                                                      remediation: remove routine accounts from     
                                                      the docker group and drive Docker through a   
                                                      restricted proxy where possible               
  gpu-process-isolation           medium     fail     GPU processes owned by other users are        
                                                      visible: alice                                
                                                      pid 4242 (python) as alice; pid 5100          
                                                      (/usr/bin/dcgm) as root                       
                                                      remediation: GPU memory is shared per         
                                                      device; co-tenants can interact with other    
                                                      workloads' contexts — separate tenants per    
                                                      GPU or MIG slice                              
  toolkit-cuda-compat-libs        medium     fail     containers may mount CUDA compatibility       
                                                      libraries onto the host                       
                                                      features.allow-cuda-compat-libs-from-contain  
                                                      er = true                                     
                                                      remediation: set                              
                                                      allow-cuda-compat-libs-from-container =       
                                                      false unless the fleet explicitly relies on   
                                                      forward compatibility, and prefer CDI mode    
  toolkit-no-cgroups              medium     fail     device cgroup isolation is disabled           
                                                      (no-cgroups = true)                           
                                                      libnvidia-container injects every GPU and     
                                                      device node into each container that          
                                                      requests any device, ignoring the device      
                                                      cgroup scope                                  
                                                      remediation: set no-cgroups = false under     
                                                      so device isolation is enforced               
  container-image-pinning         low        fail     2 of 2 running container(s) run from          
                                                      unpinned images                               
                                                      gpu-trainer (image                           
                                                      'nvidia/cuda:12.4.1-base-ubuntu22.04' has a   
                                                      mutable tag but no digest); notebook (image   
                                                      'jupyter/tensorflow-notebook:latest' has a    
                                                      floating tag and no digest)                   
                                                      remediation: reference images by digest       
                                                      (@sha256:...) so runtime pulls cannot drift   
  docker-no-new-privileges        low        fail     containers may gain privileges through        
                                                      setuid binaries                               
                                                      daemon.json sets no default;                  
                                                      no-new-privileges blocks setuid/suid          
                                                      escalation inside containers                  
                                                      remediation: set no-new-privileges per        
                                                      container (--security-opt no-new-privileges)  
                                                      or as a daemon default where the engine       
                                                      supports it                                   
  docker-rootless                 low        fail     dockerd runs as root (not rootless)           
                                                      docker info security options do not mention   
                                                      rootless                                      
                                                      remediation: run rootless Docker where the    
                                                      GPU driver and toolkit support it             
  docker-userns-remap             low        fail     containers run as root without user           
                                                      namespace remapping                           
                                                      no userns-remap in daemon.json and no userns  
                                                      in docker info security options               
                                                      remediation: set "userns-remap": "default"    
                                                      in daemon.json where workloads tolerate it    
  gpu-mig-mode                    low        fail     MIG partitioning is disabled; each GPU is     
                                                      one shared device                             
                                                      mig.mode.current per GPU: Disabled, Disabled  
                                                      remediation: enable MIG to give workloads     
                                                      isolated GPU slices where the hardware        
                                                      supports it                                   
  gpu-persistence-mode            low        fail     persistence mode disabled on 2 of 2 GPU(s)    
                                                      without persistence the driver initialises    
                                                      and tears down per client, adding churn and   
                                                      inconsistent device state                     
                                                      remediation: enable persistence mode          
                                                      (nvidia-smi -pm 1) or run                     
                                                      nvidia-persistenced                           
  toolkit-ldconfig-path           low        fail     ldconfig points at a non-default path;        
                                                      verify it is host-controlled                  
                                                      ldconfig = '/tmp/host-ldconfig'              
                                                      remediation: confirm the path is a host       
                                                      rootfs binary (a leading @ means: resolve     
                                                      inside the container rootfs); writable or     
                                                      container-supplied paths let a compromised    
                                                      container influence host library loading      
  cdi-specs                       info       pass     no CDI specs found under /etc/cdi or          
                                                      /var/run/cdi                                 
                                                      the toolkit runs in legacy device-injection   
                                                      mode rather than CDI                          
                                                      remediation: prefer CDI specs (nvidia-ctk     
                                                      cdi generate) for narrower, nameable device   
                                                      access                                       
  gpu-driver                      info       pass     NVIDIA driver 550.54.15 on 2 GPU(s)           
                                                      (reported, not matched against CVEs)          
                                                      driver_version per GPU: 550.54.15, 550.54.15  
                                                                                                    
22 fail, 0 unknown, 2 pass — fail-on: low (threshold breached, exit 1)
```

In JSON mode the same run emits one object with a `summary`, the `exit_code`
the run would produce, and every finding as a structured record — suitable for
consumption from CI or a config-management pipeline.

## Design notes

- **One host abstraction.** Every probe — commands, file reads, `stat`,
  directory listings — goes through a single `HostView` interface
  (`src/gpu_posture/probes.py`). Checks hold no I/O of their own, so the whole
  suite runs against recorded fixtures (`tests/fixtures/weak_host`,
  `tests/fixtures/hardened_host`) with no host or network access.
- **Advisories are data, not code.** `src/gpu_posture/data/advisories.yaml`
  carries the id, component, affected range, fixed version and source URL of
  each advisory; version comparison uses `packaging.version`.
- **Severity vs status.** A finding's severity says how much it matters; its
  status says what was observed. `unknown` findings (checks that need root or
  docker-group access) never influence the exit code — the tool reports rather
  than fails when it cannot read something.
- **Fail policy.** `--fail-on` maps to the lowest severity that should trip a
  non-zero exit (default `high`).
- **Diagnostics via `logging`** to stderr; the report itself is the only thing
  written to stdout.

## Limitations — what it does NOT do

- It is **not a vulnerability scanner**: there is no CVE feed, no network
  scanning, and no matching beyond the small bundled advisory list. In
  particular it does **not** match the NVIDIA *driver* or the kernel against
  CVEs (the driver version is reported only).
- It does not cover container runtimes other than Docker (podman, containerd,
  cri-o) or orchestrator-level policy (Kubernetes admission, device plugins).
- daemon.json is not the whole truth: on systemd hosts dockerd flags in unit
  drop-ins can add listeners the file does not show.
- Container checks are point-in-time over `docker ps`; stopped containers,
  images on disk, compose/Kubernetes manifests and CI pipelines are not
  inspected.
- Root or docker-group membership is required for the container and some
  daemon checks; without it those findings are `unknown`, not `pass`.
- The tool is strictly read-only and offers no remediation automation.

## References

- [NVIDIA Container Toolkit](https://github.com/NVIDIA/nvidia-container-toolkit)
- [Docker security documentation](https://docs.docker.com/engine/security/)
- [CVE-2024-0132 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2024-0132)
- [CVE-2025-23359 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2025-23359)
- [CVE-2025-23266 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2025-23266)

## Licence

MIT — see [LICENSE](LICENSE).
