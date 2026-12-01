import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

CONFIG = Path("/etc/wireguard")
MANAGED = re.compile(r"vp-sc[0-9]{2}")
UNIT = re.compile(r"(?:xray(?:@[a-zA-Z0-9_.-]+)?|wg-quick@[a-zA-Z0-9_.-]{1,15})\.service")
MARKER = "# VPS Controller managed\n"


def run(*args, data=None, check=True):
    return subprocess.run(
        args, input=data, text=True, capture_output=True, check=check, timeout=15
    )


def instances():
    active = run("systemctl", "list-units", "--type=service", "--all", "--plain",
                 "--no-legend", "--no-pager").stdout
    installed = run("systemctl", "list-unit-files", "--type=service",
                    "--no-legend", "--no-pager").stdout
    units = {row.split()[0] for row in (active + "\n" + installed).splitlines()
             if row.split() and UNIT.fullmatch(row.split()[0])}
    for path in CONFIG.glob("*.conf"):
        unit = f"wg-quick@{path.stem}.service"
        if UNIT.fullmatch(unit):
            units.add(unit)
    return sorted(units)


def describe(unit):
    protocol = "WireGuard" if unit.startswith("wg-quick@") else "Xray"
    name = unit.removeprefix("wg-quick@").removesuffix(".service")
    state = run("systemctl", "is-active", unit, check=False).stdout.strip()
    result = {"unit": unit, "name": name, "protocol": protocol, "state": state,
              "managed": False, "peers": []}
    if protocol == "WireGuard" and MANAGED.fullmatch(name):
        config = CONFIG / f"{name}.conf"
        if config.is_file() and config.read_text().startswith(MARKER):
            result["managed"] = True
            result["peers"] = [
                {"name": label, "address": address}
                for label, address in re.findall(
                    r"^# Client: ([^\n]+)\n\[Peer\]\nPublicKey = [^\n]+\nAllowedIPs = ([^\n]+)$",
                    config.read_text(), re.M
                )
            ]
    return result


def atomic_write(path, contents):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            handle.write(contents)
            handle.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def wg(*args, data=None):
    if not shutil.which("wg") or not shutil.which("wg-quick"):
        raise ValueError("На VPS нужны пакеты wireguard-tools и поддержка WireGuard в ядре.")
    return run("wg", *args, data=data).stdout.strip()


def create(port):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("Введите UDP-порт от 1024 до 65535.")
    if run("ss", "-H", "-lun", f"sport = :{port}").stdout.strip():
        raise ValueError("UDP-порт уже занят.")
    routes = run("ip", "-j", "route", "show", "table", "all").stdout
    import ipaddress
    networks = []
    for route in json.loads(routes):
        destination = route.get("dst", "default")
        if destination != "default":
            networks.append(ipaddress.ip_network(destination, strict=False))
    configs = "\n".join(file.read_text() for file in CONFIG.glob("vp-sc*.conf"))
    if re.search(rf"^ListenPort = {port}$", configs, re.M):
        raise ValueError("Этот порт уже задан для другого инстанса.")
    for index in range(1, 100):
        name = f"vp-sc{index:02}"
        path = CONFIG / f"{name}.conf"
        net = ipaddress.ip_network(f"10.77.{index}.0/24")
        allocated = any(net.overlaps(other) for other in networks)
        if not path.exists() and not allocated:
            break
    else:
        raise ValueError("Не удалось подобрать свободную подсеть WireGuard.")
    private = wg("genkey")
    unit = f"wg-quick@{name}.service"
    atomic_write(path, f"{MARKER}[Interface]\nPrivateKey = {private}\n"
                       f"Address = 10.77.{index}.1/24\nListenPort = {port}\n")
    try:
        run("systemctl", "start", unit)
        run("systemctl", "enable", unit)
    except (subprocess.SubprocessError, OSError):
        stopped = run("systemctl", "disable", "--now", unit, check=False)
        if stopped.returncode == 0:
            path.unlink()
        raise ValueError("WireGuard не запустился. Проверьте поддержку WireGuard и состояние службы.")
    return {"instance": describe(unit)}


def add_peer(unit, label, endpoint):
    instance = describe(unit)
    if not instance["managed"]:
        raise ValueError("Профили добавляются в инстансы WireGuard, созданные через панель.")
    if not isinstance(label, str) or not re.fullmatch(r"[\w .-]{1,48}", label):
        raise ValueError("Введите название профиля до 48 символов.")
    if any(peer["name"] == label for peer in instance["peers"]):
        raise ValueError("Профиль с таким названием уже есть.")
    name = instance["name"]
    path = CONFIG / f"{name}.conf"
    original = path.read_text()
    index = int(name[-2:])
    subnet = f"10.77.{index}"
    addresses = {peer["address"] for peer in instance["peers"]}
    address = next((f"{subnet}.{i}/32" for i in range(2, 255)
                    if f"{subnet}.{i}/32" not in addresses), None)
    if not address:
        raise ValueError("В этой подсети закончились свободные адреса.")
    private = wg("genkey")
    public = wg("pubkey", data=private + "\n")
    server_private = re.search(r"^PrivateKey = (.+)$", original, re.M)[1]
    server_public = wg("pubkey", data=server_private + "\n")
    port = re.search(r"^ListenPort = (\d+)$", original, re.M)[1]
    peer = f"\n# Client: {label}\n[Peer]\nPublicKey = {public}\nAllowedIPs = {address}\n"
    atomic_write(path, original + peer)
    try:
        if instance["state"] == "active":
            wg("set", name, "peer", public, "allowed-ips", address)
    except (subprocess.SubprocessError, OSError):
        atomic_write(path, original)
        raise ValueError("Не удалось добавить профиль в работающий WireGuard.")
    if ":" in endpoint:
        endpoint = f"[{endpoint}]"
    profile = (f"[Interface]\nPrivateKey = {private}\nAddress = {address}\n\n"
               f"[Peer]\nPublicKey = {server_public}\nAllowedIPs = {subnet}.0/24\n"
               f"Endpoint = {endpoint}:{port}\nPersistentKeepalive = 25\n")
    return {"profile": profile, "filename": f"{name}-{address.split('/')[0]}.conf"}


def main(request):
    action = request.get("action")
    if action == "list":
        return {"instances": [describe(unit) for unit in instances()]}
    if os.geteuid():
        raise ValueError("Для изменения служб нужно SSH-подключение под root.")
    os.umask(0o077)
    CONFIG.mkdir(mode=0o700, exist_ok=True)
    with open("/run/lock/vps-controller-vpn.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == "create":
            return create(request.get("port"))
        unit = request.get("unit")
        if not isinstance(unit, str) or unit not in instances():
            raise ValueError("VPN-служба не найдена.")
        if action == "peer":
            return add_peer(unit, request.get("name"), request["endpoint"])
        if action in ("start", "stop", "restart"):
            run("systemctl", action, unit)
            return {"instance": describe(unit)}
        raise ValueError("Неизвестная VPN-операция.")


try:
    print(json.dumps(main(json.load(sys.stdin))))
except ValueError as error:
    print(json.dumps({"error": str(error)}))
except BlockingIOError:
    print(json.dumps({"error": "Другая VPN-операция уже выполняется."}))
except (OSError, subprocess.SubprocessError, TypeError):
    print(json.dumps({"error": "Команда VPN завершилась ошибкой. Проверьте состояние службы и доступ SSH."}))
