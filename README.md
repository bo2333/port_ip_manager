# port-ip-manager

主机与 Docker 容器的来源 IP 防火墙规则管理服务。通过一个 HTTP GET API 接收参数；参数名称由环境变量配置，不要求调用方固定使用 `pas`、`port`、`act`、`ip`、`cntr`。

## 1. 项目结构

```text
port-ip-manager/
├── main.py                         # HTTP 接入、参数解析、调度入口
├── install.sh                      # 系统识别、依赖安装、文件布置、systemd 注册
├── config/
│   └── port-ip-manager.def.env     # 原始环境模板，按原内容保留
├── service/
│   └── port-ip-manager.def.service # 原始 systemd 模板，按原内容保留
├── core/
│   ├── config.py                   # 配置读取与校验
│   ├── auth.py                     # 内存认证限流
│   ├── request.py                  # HTTP 参数规范化
│   └── dispatcher.py               # 请求调度
├── adapters/
│   ├── common.py                   # 命令执行、Docker inspect、规则账本
│   ├── factory.py                  # 平台适配器选择
│   ├── ubuntu/adapter.py           # Ubuntu UFW / ufw-docker 集成
│   └── centos/adapter.py           # CentOS firewalld / DOCKER-USER
└── tests/
    └── test_core.py                # 离线核心逻辑测试
```

`main.py` 不包含 UFW、firewalld 或 iptables 命令。不同发行版的防火墙实现各自位于独立适配器中。

## 2. 支持平台

| 平台 | 主机防火墙 | Docker 规则 | 说明 |
|---|---|---|---|
| Ubuntu 22.04 / 24.04 / 26.04+ | UFW | UFW routed rules + ufw-docker 集成 | 需安装 Docker CLI 和 `ufw-docker`；服务不调用 `ufw-docker allow`，避免其默认 `from any` 规则破坏来源 IP 限制 |
| CentOS 9 / 10 | firewalld rich rules | iptables/ip6tables `DOCKER-USER` | Docker 必须使用创建 `DOCKER-USER` 链的 iptables 转发模式 |

不支持的发行版或版本会在启动/安装阶段明确报错，不会自动套用相近发行版的规则。

## 3. 安装

```bash
sudo bash install.sh
```

安装器会：

1. 检测 Ubuntu 22/24/26+ 或 CentOS 9/10。
2. 安装 Python 3 和对应防火墙工具。
3. Ubuntu 配置了非空 `PIM_DOCKER_PORTS` 时，检查/安装上游 `ufw-docker` 命令。
4. 将 Python 服务安装到 `/opt/port-ip-manager/`。
5. 将 `main.py` 安装为 `port_ip_manager.py`，与原 service 文件中的 `ExecStart` 保持一致。
6. 首次安装时复制 env 和 service 模板；若目标文件已存在，则保留现有文件，不覆盖。
7. 注册并启动 `port-ip-manager.service`。

### 安装器的安全边界

安装器不会执行 `ufw reset`、不会清空 iptables/nftables 规则、不会关闭 Docker iptables 管理，也不会自动启用 UFW。UFW 若处于 inactive 状态，安装器会提示管理员先放行 SSH 端口和 API 监听端口，再手动启用。

`ufw-docker install` 会修改 UFW 的 `after.rules` / `after6.rules` 集成文件。安装器在执行这一步前会提示并要求确认；非交互环境可显式设置 `PIM_INSTALL_UFW_DOCKER=1`。该操作由上游脚本执行，不会被本项目静默替代。

## 4. 配置

配置文件：`/etc/port-ip-manager.env`。原始模板位于 `config/port-ip-manager.def.env`。安装器不会重写模板中的值。

| 变量 | 作用 | 示例 |
|---|---|---|
| `PIM_LISTEN_HOST` | HTTP 监听地址 | `0.0.0.0` |
| `PIM_LISTEN_PORT` | HTTP 监听端口 | `8090` |
| `PIM_LOG_FILE` | 应用日志文件 | `/var/log/port-ip-manager.log` |
| `PIM_PASSWORD` | API 密码，必填 | 请修改默认值 |
| `PIM_ERR_SEC` | 每次错误密码后的锁定秒数序列 | `120,180,600,1200,7200` |
| `PIM_PASSWORD_PARAM` | 密码参数名 | `pas` |
| `PIM_PORTS_PARAM` | 端口参数名 | `port` |
| `PIM_ACT` | 动作参数名 | `act` |
| `PIM_IP_PARAM` | 来源 IP 参数名 | `ip` |
| `PIM_CNTR_PARAM` | Docker 容器名参数名 | `cntr` |
| `PIM_PORTS` | 可管理的宿主机端口白名单 | `22` |
| `PIM_DOCKER_PORTS` | 可管理的容器内部端口白名单 | `443,8080` |

`PIM_PORTS` 和 `PIM_DOCKER_PORTS` 相互独立。任一项为空，代表对应范围完全关闭，不会退化成“允许所有端口”。端口值必须为 1–65535 的十进制整数。

### 关于 PIM_ERR_SEC

程序按配置顺序使用延迟值：第 1 次错误使用第 1 个值，第 2 次错误使用第 2 个值，以此类推；超过列表长度后重复使用最后一个值。较短锁定到期后保留失败次数以实现递增；最后一个延迟到期后清除该来源的状态。正确密码立即清除状态。状态只保存在进程内存，重启服务会清空。

当前模板值是 `120,180,600,1200,7200`，因此第 5 次及后续失败对应 7200 秒（2 小时）。模板注释中的“等 1 小时”与数值不一致；程序尊重明确配置的数值，不擅自把 7200 改为 3600。

## 5. HTTP API

模板默认参数名：

- 密码：`pas`
- 端口：`port`
- 动作：`act`，值为 `add` 或 `del`
- 来源 IP：`ip`
- Docker 容器名：`cntr`

### 宿主机规则

添加：

```text
GET /?pas=YOUR_PASSWORD&port=22&act=add&ip=203.0.113.10
```

删除指定来源 IP：

```text
GET /?pas=YOUR_PASSWORD&port=22&act=del&ip=203.0.113.10
```

删除该宿主机端口下所有具体来源 IP 规则：

```text
GET /?pas=YOUR_PASSWORD&port=22&act=del
```

### Docker 容器规则

添加容器内部 443 端口的来源 IP：

```text
GET /?pas=YOUR_PASSWORD&port=443&act=add&ip=203.0.113.10&cntr=web
```

删除指定来源 IP：

```text
GET /?pas=YOUR_PASSWORD&port=443&act=del&ip=203.0.113.10&cntr=web
```

删除该容器内部端口下由本服务创建的所有来源 IP 规则：

```text
GET /?pas=YOUR_PASSWORD&port=443&act=del&cntr=web
```

只在 `cntr` 参数非空时才进入 Docker 范围；此时 `port` 必须属于 `PIM_DOCKER_PORTS`，且表示容器内部端口，不是宿主机映射端口。Docker 容器必须存在、运行并且该内部端口具有已发布的 TCP/UDP 映射。服务从 `docker inspect` 读取容器 IP、端口协议和容器 ID。

### 参数安全

- 所有配置的参数名都拒绝重复传入。
- 动作只接受 `add` / `del`。
- 添加操作必须提供一个合法 IPv4 或 IPv6 地址。
- 删除动作不提供 IP 时，只删除该端口范围内由本服务管理的具体 IP 规则；不会删除 `Anywhere` 规则。
- 密码不写入应用日志；HTTP 请求目标不记录，避免把 query 中的密码写入日志。
- 建议仅在可信网络或 HTTPS 反向代理之后开放该 GET API。GET 查询参数可能被客户端、代理或上游访问日志记录，生产环境应优先使用隔离网络，并在代理侧关闭完整 URL 日志。

## 6. 防火墙适配细节

### Ubuntu

宿主机规则使用 UFW `allow from <source> to any port <port>`。删除时只匹配目标端口、方向 IN、动作 ALLOW 且来源是单一具体 IP 的规则；`Anywhere`、`Anywhere (v6)`、端口范围以及非 IP 来源规则均保留。

Docker 规则使用 `ufw route allow proto ... from <source> to <container_ip> port <container_internal_port>`。服务先执行 `ufw-docker check`，确认 Docker/UFW 转发集成存在。不会调用上游 `ufw-docker allow`，因为上游该命令默认创建 `from any` 的转发规则，不符合本项目的来源 IP 管理语义。

Docker 规则的精确删除参数保存在 `/var/lib/port-ip-manager/docker-rules.json`。该账本仅记录本服务创建的规则，不记录密码或认证失败信息；使用原子替换写入。即使容器重建导致 IP 改变，也会按容器名找到旧账本记录并删除旧规则。

### CentOS

宿主机规则通过当前 firewalld 默认 zone 添加来源地址 rich rules，分别管理 TCP 和 UDP。删除时只删除当前默认 zone 中来源是具体 IP、目标端口匹配且动作是 accept 的 rich rules。

Docker 规则写入 `DOCKER-USER` 链，按来源 IP、容器 IP、容器内部端口和协议精确匹配。若 Docker 没有创建 `DOCKER-USER` 链，服务会拒绝操作，不会自行创建链或改写 Docker/firewalld 总体策略。

## 7. 服务管理

```bash
sudo systemctl status port-ip-manager.service
sudo systemctl restart port-ip-manager.service
sudo systemctl stop port-ip-manager.service
sudo systemctl start port-ip-manager.service
sudo journalctl -u port-ip-manager.service -f
```

### 修改服务相头后
- 如：/etc/port-ip-manager.env 中的字段名 端口
```bash
sudo systemctl daemon-reload
sudo systemctl restart port-ip-manager.service
```

应用日志位置由 `PIM_LOG_FILE` 决定。

## 8. 更新

1. 备份 `/etc/port-ip-manager.env` 和 `/var/lib/port-ip-manager/docker-rules.json`。
2. 解压新版本。
3. 运行 `sudo bash install.sh`。
4. 安装器会更新 `/opt/port-ip-manager/` 程序文件，但保留已有 env 和 systemd unit。
5. 如新版本确实需要新增环境变量，请手动审阅模板并合并，不会自动覆盖管理员配置。

## 9. 测试

在项目根目录执行：

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q main.py core adapters
```

测试不需要真实防火墙或 Docker。实际规则变更应先在测试机验证，并在生产变更前备份 UFW/firewalld 配置。

## 10. 已知边界与运维注意事项

1. Ubuntu Docker 适配依赖 `ufw-docker` 转发集成。上游 `ufw-docker allow` 的默认 `from any` 语义不适合本项目，因此服务只用其 `check` 验证集成，不通过它添加通配规则。
2. CentOS Docker 适配要求 Docker 使用 iptables 兼容链并存在 `DOCKER-USER`。如果使用 Docker 原生 nftables 后端且没有该链，Docker 操作将失败关闭；不会猜测其他链名。
3. Docker 规则账本记录本服务创建的精确规则。手工删除账本文件会失去自动定位旧规则的依据；不要手动编辑该文件。
4. Docker 守护进程重启可能重建 `DOCKER-USER` 链内容。若 Docker 规则消失，应通过 API 重新添加对应来源 IP 规则。
5. 本服务不会自动启用 UFW，也不会代替管理员建立默认拒绝策略。添加来源 IP 规则本身不等于把该端口变成“仅允许此 IP”；端口原有的 Anywhere 放行规则仍然有效。若目标是严格白名单，必须先由管理员确认并调整该端口的默认规则。
6. API 使用 GET 参数传递密码是既有接口约定，存在 URL 暴露风险。当前版本已避免应用日志记录完整请求路径，但无法控制浏览器历史、反向代理、负载均衡器或客户端日志。
