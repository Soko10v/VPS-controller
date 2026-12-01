import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import quote, urlencode
from uuid import uuid4

CONFIG = Path("/etc/wireguard")
XRAY = Path("/etc/vps-controller-xray")
SYSTEMD = Path("/etc/systemd/system")
FORWARDING = Path("/etc/sysctl.d/90-vps-controller-wireguard.conf")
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
    if os.geteuid():
        return result
    if protocol == "Xray" and re.fullmatch(r"xray@vps-controller-[0-9]{2}", name):
        path = XRAY / f"{name}.json"
        if path.is_file():
            inbound = json.loads(path.read_text())["inbounds"][0]
            result["managed"] = True
            result["mode"] = "reality"
            result["port"] = inbound["port"]
            result["peers"] = [{"name": peer["email"]} for peer in inbound["settings"]["clients"]]
    if protocol == "WireGuard" and MANAGED.fullmatch(name):
        config = CONFIG / f"{name}.conf"
        if config.is_file() and config.read_text().startswith(MARKER):
            result["managed"] = True
            result["mode"] = "full" if "# Mode: full" in config.read_text() else "split"
            result["peers"] = [
                {"name": label, "address": address.split(",")[0]}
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


def create(port, full):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("Введите UDP-порт от 1024 до 65535.")
    if run("ss", "-H", "-lun", f"sport = :{port}").stdout.strip():
        raise ValueError("UDP-порт уже занят.")
    routes = run("ip", "-j", "route", "show", "table", "all").stdout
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
    address = f"10.77.{index}.1/24"
    mode = ""
    hooks = ""
    forward_file = None
    rules = []
    if full:
        for tool in ("iptables", "ip6tables", "sysctl"):
            if not shutil.which(tool):
                raise ValueError(f"Для полного туннеля на VPS нужна команда {tool}.")
        mode = "# Mode: full\n"
        address += f", fd77:{index:x}::1/64"
        subnet = f"10.77.{index}.0/24"
        rules = [
            ("iptables -t nat", f"POSTROUTING -s {subnet} ! -o %i -j MASQUERADE"),
            ("iptables", f"FORWARD -i %i -s {subnet} ! -o %i -j ACCEPT"),
            ("iptables", f"FORWARD -o %i -d {subnet} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"),
            ("ip6tables", "FORWARD -i %i -j REJECT"),
        ]
        for command, rule in rules:
            chain, options = rule.split(" ", 1)
            hooks += (f"PostUp = {command} -C {rule} || {command} -I {chain} 1 {options}\n"
                      f"PostDown = {command} -D {rule} || true\n")
        forward_file = FORWARDING
    atomic_write(path, f"{MARKER}{mode}[Interface]\nPrivateKey = {private}\n"
                       f"Address = {address}\nListenPort = {port}\n{hooks}")
    try:
        run("systemctl", "start", unit)
        run("systemctl", "enable", unit)
        if forward_file:
            previous_forwarding = run("sysctl", "-n", "net.ipv4.ip_forward").stdout.strip()
            if previous_forwarding != "1":
                run("sysctl", "-w", "net.ipv4.ip_forward=1")
            try:
                atomic_write(forward_file, "net.ipv4.ip_forward = 1\n")
            except OSError:
                if previous_forwarding != "1":
                    run("sysctl", "-w", f"net.ipv4.ip_forward={previous_forwarding}")
                raise
    except (subprocess.SubprocessError, OSError):
        stopped = run("systemctl", "disable", "--now", unit, check=False)
        if stopped.returncode == 0:
            for command, rule in rules:
                run(*command.split(), "-D", *rule.replace("%i", name).split(), check=False)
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
    allowed = address
    dns = ""
    routes = f"{subnet}.0/24"
    if instance.get("mode") == "full":
        octet = int(address.split("/")[0].split(".")[-1])
        allowed += f", fd77:{index:x}::{octet:x}/128"
        dns = "DNS = 1.1.1.1, 9.9.9.9\n"
        routes = "0.0.0.0/0, ::/0"
    peer = f"\n# Client: {label}\n[Peer]\nPublicKey = {public}\nAllowedIPs = {allowed}\n"
    atomic_write(path, original + peer)
    try:
        if instance["state"] == "active":
            wg("set", name, "peer", public, "allowed-ips", allowed.replace(" ", ""))
    except (subprocess.SubprocessError, OSError):
        atomic_write(path, original)
        raise ValueError("Не удалось добавить профиль в работающий WireGuard.")
    if ":" in endpoint:
        endpoint = f"[{endpoint}]"
    profile = (f"[Interface]\nPrivateKey = {private}\nAddress = {allowed}\n{dns}\n"
               f"[Peer]\nPublicKey = {server_public}\nAllowedIPs = {routes}\n"
               f"Endpoint = {endpoint}:{port}\nPersistentKeepalive = 25\n")
    return {"profile": profile, "filename": f"{name}-{address.split('/')[0]}.conf"}


def xray_binary():
    binary = shutil.which("xray")
    if not binary:
        binary = next((path for path in ("/usr/local/bin/xray", "/usr/bin/xray", "/usr/local/x-ui/bin/xray-linux-amd64")
                       if os.access(path, os.X_OK)), None)
    if not binary:
        raise ValueError("На VPS нужен установленный Xray с поддержкой REALITY.")
    return binary


def xray_keys(binary, private=None):
    args = ("-i", private) if private else ()
    output = run(binary, "x25519", *args).stdout
    fields = {line.partition(":")[0].lower().replace(" ", ""): line.partition(":")[2].strip()
              for line in output.splitlines() if ":" in line}
    private = private or fields.get("privatekey")
    public = fields.get("password") or fields.get("publickey")
    if not all(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{43}", value)
               for value in (private, public)):
        raise ValueError("Не удалось получить ключи REALITY из вывода Xray.")
    return private, public


def reality_target(host):
    if not isinstance(host, str) or not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}", host):
        raise ValueError("Укажите имя внешнего HTTPS-сайта для REALITY.")
    addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)})
    if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
        raise ValueError("Имя REALITY должно указывать на публичный HTTPS-адрес.")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection((addresses[0], 443), timeout=5) as connection:
        with context.wrap_socket(connection, server_hostname=host):
            return addresses[0] + ":443"


def create_reality(port, host):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("Введите TCP-порт от 1024 до 65535.")
    if run("ss", "-H", "-ltn", f"sport = :{port}").stdout.strip():
        raise ValueError("TCP-порт уже занят.")
    binary = xray_binary()
    target = reality_target(host)
    XRAY.mkdir(mode=0o700, exist_ok=True)
    for existing in XRAY.glob("xray@vps-controller-*.json"):
        if json.loads(existing.read_text())["inbounds"][0]["port"] == port:
            raise ValueError("Этот TCP-порт уже задан для другого инстанса.")
    for index in range(1, 100):
        name = f"xray@vps-controller-{index:02}"
        unit = name + ".service"
        unit_path = SYSTEMD / unit
        config = XRAY / f"{name}.json"
        if not config.exists() and not unit_path.exists():
            break
    else:
        raise ValueError("Нет свободного имени для инстанса Xray.")
    private, _ = xray_keys(binary)
    rate = {"afterBytes": 0, "bytesPerSec": 16384, "burstBytesPerSec": 32768}
    data = {"log": {"loglevel": "warning"}, "inbounds": [{
        "listen": "0.0.0.0", "port": port, "protocol": "vless",
        "settings": {"decryption": "none", "clients": []},
        "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
            "dest": target, "serverNames": [host], "privateKey": private, "shortIds": [secrets.token_hex(8)],
            "limitFallbackUpload": rate, "limitFallbackDownload": rate
        }}
    }], "outbounds": [{"protocol": "freedom"}]}
    atomic_write(config, json.dumps(data))
    try:
        run(binary, "run", "-test", "-config", str(config))
        atomic_write(unit_path, f"""[Unit]
Description=VPS Controller VLESS REALITY
After=network-online.target
[Service]
DynamicUser=yes
NoNewPrivileges=yes
LoadCredential=config.json:{config}
ExecStart={binary} run -config %d/config.json
Restart=on-failure
[Install]
WantedBy=multi-user.target
""")
        unit_path.chmod(0o644)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", unit)
        run("systemctl", "is-active", "--quiet", unit)
    except (subprocess.SubprocessError, OSError):
        stopped = run("systemctl", "disable", "--now", unit, check=False)
        if stopped.returncode == 0 or not unit_path.exists():
            unit_path.unlink(missing_ok=True)
            config.unlink(missing_ok=True)
            run("systemctl", "daemon-reload", check=False)
        raise ValueError("Xray отклонил конфигурацию или не запустился. Проверьте версию Xray и порт.")
    return {"instance": describe(unit)}


def add_reality_peer(unit, label, endpoint):
    instance = describe(unit)
    if not instance["managed"]:
        raise ValueError("Профили REALITY выдаются для инстансов, созданных через панель.")
    if not isinstance(label, str) or not re.fullmatch(r"[\w .-]{1,48}", label):
        raise ValueError("Введите название профиля до 48 символов.")
    if any(peer["name"] == label for peer in instance["peers"]):
        raise ValueError("Профиль с таким названием уже есть.")
    binary = xray_binary()
    path = XRAY / f"{instance['name']}.json"
    data = json.loads(path.read_text())
    inbound = data["inbounds"][0]
    reality = inbound["streamSettings"]["realitySettings"]
    _, public = xray_keys(binary, reality["privateKey"])
    access_id = str(uuid4())
    flow = "xtls-rprx-vision"
    inbound["settings"]["clients"].append({"id": access_id, "email": label, "flow": flow})
    update_reality(path, data, unit, instance["state"] == "active")
    if ":" in endpoint:
        endpoint = f"[{endpoint}]"
    query = urlencode({"type": "tcp", "security": "reality", "encryption": "none", "flow": flow,
                       "sni": reality["serverNames"][0], "fp": "chrome", "pbk": public, "sid": reality["shortIds"][0]})
    return {"uri": f"vless://{access_id}@{endpoint}:{inbound['port']}?{query}#{quote(label, safe='')}"}


def update_reality(path, data, unit, active):
    binary = xray_binary()
    original = path.read_text()
    atomic_write(path, json.dumps(data))
    try:
        run(binary, "run", "-test", "-config", str(path))
        if active:
            run("systemctl", "restart", unit)
            run("systemctl", "is-active", "--quiet", unit)
    except (subprocess.SubprocessError, OSError):
        atomic_write(path, original)
        if active:
            run("systemctl", "restart", unit, check=False)
        raise ValueError("Изменения профиля REALITY не применились.")


def revoke_peer(unit, label):
    instance = describe(unit)
    if not instance["managed"] or not any(peer["name"] == label for peer in instance["peers"]):
        raise ValueError("Профиль не найден.")
    active = instance["state"] == "active"
    if instance["protocol"] == "Xray":
        path = XRAY / f"{instance['name']}.json"
        data = json.loads(path.read_text())
        settings = data["inbounds"][0]["settings"]
        settings["clients"] = [peer for peer in settings["clients"] if peer["email"] != label]
        update_reality(path, data, unit, active)
    else:
        name = instance["name"]
        path = CONFIG / f"{name}.conf"
        original = path.read_text()
        match = re.search(rf"^# Client: {re.escape(label)}\n\[Peer\]\nPublicKey = ([^\n]+)\nAllowedIPs = [^\n]+\n",
                          original, re.M)
        if not match:
            raise ValueError("Профиль WireGuard не найден в конфигурации.")
        atomic_write(path, original[:match.start()] + original[match.end():])
        try:
            if active:
                wg("set", name, "peer", match[1], "remove")
        except (subprocess.SubprocessError, OSError):
            atomic_write(path, original)
            raise ValueError("Не удалось отозвать профиль WireGuard.")
    return {"instance": describe(unit)}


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
            if request.get("protocol") == "reality":
                return create_reality(request.get("port"), request.get("target"))
            return create(request.get("port"), request.get("protocol") == "wireguard")
        unit = request.get("unit")
        if not isinstance(unit, str) or unit not in instances():
            raise ValueError("VPN-служба не найдена.")
        if action == "peer":
            if unit.startswith("xray@"):
                return add_reality_peer(unit, request.get("name"), request["endpoint"])
            return add_peer(unit, request.get("name"), request["endpoint"])
        if action == "revoke":
            return revoke_peer(unit, request.get("name"))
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
except (OSError, subprocess.SubprocessError, TypeError, KeyError):
    print(json.dumps({"error": "Команда VPN завершилась ошибкой. Проверьте состояние службы и доступ SSH."}))
