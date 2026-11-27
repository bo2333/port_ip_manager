## 项目结构
```text
port-ip-manager/
├── main.py                         # HTTP 接入、解析、认证、调度
├── install.sh                      # 安装与部署入口
│
├── config/
│   └── port-ip-manager.def.env     # 原文件，保持不变
│
├── service/
│   └── port-ip-manager.def.service # 原文件，保持不变
│
├── adapters/
│   ├── __init__.py
│   ├── base.py                     # 防火墙适配器统一接口
│   ├── ubuntu/
│   │   ├── __init__.py
│   │   ├── detector.py             # Ubuntu 版本识别
│   │   ├── ufw.py                  # UFW 主机规则管理
│   │   └── docker.py               # Docker 端口规则管理
│   │
│   └── centos/
│       ├── __init__.py
│       ├── detector.py             # CentOS 版本识别
│       ├── firewalld.py            # firewalld 主机规则管理
│       └── docker.py               # Docker 端口规则管理
│
├── core/
│   ├── __init__.py
│   ├── config.py                   # 环境配置加载与校验
│   ├── auth.py                     # 认证、错误次数、锁定
│   ├── request.py                  # GET 参数字段映射
│   └── dispatcher.py               # 业务调度
│
└── README.md
```