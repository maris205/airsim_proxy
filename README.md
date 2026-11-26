# AirSim Proxy

在本地运行 AirSim，在公网服务器运行中继。发布端会自动拿到域名和端口，调用端直接把这两个值传给原生 AirSim SDK。

## 1. 部署服务器

准备一台带公网 IPv4 的 Linux 服务器和 Python 3.10+。将域名的 A 记录指向服务器，在安全组和系统防火墙放行以下 TCP 端口。

| 端口 | 用途 |
| --- | --- |
| `12452` | 部署 API |
| `12453` | 本地发布端建立隧道 |
| `12454–12455` | AirSim RPC，一条在线映射占用一个端口 |

登录服务器，在用户主目录执行。将 `relay.example.com` 替换成你的域名。

```bash
git clone https://github.com/maris205/airsim_proxy.git
cd airsim_proxy
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python server.py --public-hostname relay.example.com
```

首次运行会在 `relay-state/` 自动生成部署令牌、HTTPS 证书和 SSH 主机密钥。命令以前台方式运行，使用期间保持进程在线。重启时继续使用同一状态目录。

## 2. 发布本地 AirSim

本机需要 Python 3.10+、OpenSSH 客户端和已经启动的 AirSim，默认发布 `127.0.0.1:41451`。在本机克隆这个仓库，从服务器复制下面两个文件到本地仓库根目录。

```bash
scp user@relay.example.com:airsim_proxy/relay-state/deploy-token .
scp user@relay.example.com:airsim_proxy/relay-state/tls/relay-ca.pem .
```

然后在本地仓库根目录运行。

```bash
python client.py publish --api https://relay.example.com:12452 --token-file deploy-token --ca-file relay-ca.pem
```

客户端等隧道上线后会输出一行 JSON。其中 `public_host` 和 `public_port` 是给 AirSim SDK 用的地址。

```json
{"public_host":"relay.example.com","public_port":12454,"address":"relay.example.com:12454"}
```

默认允许本地发布端的公网出口 IP 调用。若 SDK 在另一台机器运行，启动发布端时加上 `--allow-source 调用端公网IP/32`，并放行该来源访问分配的 RPC 端口。保持发布端运行，按 `Ctrl+C` 释放映射。

## 3. 用 AirSim SDK 连接

```python
import airsim

sim = airsim.MultirotorClient(ip="relay.example.com", port=12454, timeout_value=12)
assert sim.ping()
```

把示例中的域名和端口换成实际返回值。调用端沿用原生 AirSim SDK。公网 IP 变化时，更新域名的 A 记录，等 DNS 生效后重新连接。

## 部署 API

发布 CLI 已自动完成 API 调用和 SSH 注册。需要从其他程序集成时，可以直接调用 `https://relay.example.com:12452` 上的接口，使用 `Authorization: Bearer <token>` 鉴权。

| 方法与路径 | 用途 |
| --- | --- |
| `POST /v1/mappings` | 使用部署令牌创建映射，传入 Ed25519 `public_key` |
| `GET /v1/mappings/{id}` | 查询映射状态及地址 |
| `POST /v1/mappings/{id}/renew` | 续租 |
| `DELETE /v1/mappings/{id}` | 释放映射 |

创建请求还可传入 `allowed_sources`、`ttl_seconds` 和 UUID 格式的 `request_id`。响应返回 `public_host`、`public_port`、`lease_token` 和发布隧道所需的 `publisher` 参数。发布端注册完成后，状态变为 `online`。