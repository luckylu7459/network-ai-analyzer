# Network AI Analyzer - 网络抓包本地化分析工具

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Network AI Analyzer 是一款面向网络运维和安全分析场景的**本地化抓包分析工具**。通过 Tshark 进行抓包，基于规则引擎进行实时异常检测，可选接入大模型 API 进行深度分析。

## 核心能力

| 能力 | 说明 |
|------|------|
| **图形界面** | 无需命令行，点选即可抓包 |
| **场景化预设** | 13 种抓包场景（网络诊断/安全分析/业务分析/IoT），帮助精准定位问题 |
| **本地规则引擎** | 11 种本地异常检测，不调用 AI 也能发现常见攻击 |
| **单文件分发** | 打包为 EXE，Windows 直接运行，无需 Python 环境 |
| **编码自适应** | 自动处理 Windows 网卡名称乱码 |
| **可扩展 AI** | 支持对接任意大模型 API（OpenAI / Claude / 本地模型等） |

## 11 种本地异常检测规则

| 规则 | 类型 | 说明 |
|------|------|------|
| ARP 泛洪 | 🚨 严重 | ARP 请求超过正常量 5 倍 |
| SYN 洪水 | 🚨 严重 | TCP SYN 流量异常偏高 |
| 端口扫描 | 🚨 严重 | 短时间内大量目的端口尝试 |
| DNS 放大攻击 | 🚨 严重 | DNS 响应包远大于请求包 |
| UDP 洪水 | 🚨 严重 | UDP 流量异常激增 |
| ICMP 洪水 | 🚨 严重 | ICMP 流量异常偏高 |
| 广播风暴 | ⚠️ 警告 | 广播/组播占比超过 30% |
| DNS 隧道嫌疑 | ⚠️ 警告 | DNS 包大小/频率异常 |
| 可疑隧道通信 | ⚠️ 警告 | 非标准端口高流量 |
| ARP 流量异常 | ⚠️ 警告 | ARP 流量超过总流量 15% |
| 空抓包 | ⚠️ 注意 | 抓包结果为空 |

## 抓包场景预设

### 网络诊断（4 个）
- 单机直接抓取 - 本机与网关/服务器点对点流量
- WiFi 路由器出口 - NAT 后混合流量，关注广播/组播
- 核心交换汇聚口 - 数据中心汇聚层，南北+东西向混杂
- 接入交换机端口 - 终端设备多，关注广播风暴/ARP

### 安全分析（4 个）
- 防火墙外侧入口 - 外部攻击高发区，扫描/漏洞利用
- 服务器上联端口 - 业务系统边界，关注异常访问
- 邮件服务器端口 - 25/465/587/993 端口，敏感信息
- 数据库服务器端口 - 3306/5432/1433，高价值目标

### 业务分析（2 个）
- 视频会议/直播出口 - RTMP/HLS/WebRTC，大带宽低延迟
- ERP/CRM 业务系统 - HTTP API、数据库同步

### IoT 物联网（2 个）
- 智能设备网关 - MQTT/CoAP/Zigbee，小包高频
- 门禁/监控专网 - RTSP/ONVIF/SIP，固定 IP 摄像头

### 自定义
- 用户自行填写场景描述，传入 AI 获取针对性分析

## 环境要求

- **Windows** 系统
- **Wireshark**（包含 `tshark.exe`，默认路径已配置）
- **Python 3.8+**（开发模式需要）
- **大模型 API Key**（可选，AI 分析功能需要）

## 快速开始

### 使用编译好的 EXE

1. 下载 Releases 中的 `NetworkAIAnalyzer.exe`
2. 运行软件，选择网卡和抓包场景
3. 点击「开始抓包」，查看本地分析结果
4. 如需深度分析，点击「AI 深度分析」（需配置 API）

### 开发模式

```bash
git clone https://github.com/[你的用户名]/network-ai-analyzer.git
cd network-ai-analyzer
pip install -r requirements.txt
cd src
python gui.py
```

## API 配置说明

软件支持对接任意兼容 OpenAI 格式的大模型 API。首次使用需在界面中配置：

- **API 地址**：模型服务的 Endpoint，如 `https://ark.cn-beijing.volces.com/api/v3/chat/completions`
- **API Key**：从模型服务商获取的访问密钥
- **模型名称**：推理接入点 ID，如 `ep-xxx`

> 支持 OpenAI、Claude（需代理）、豆包、阿里通义、百度千帆、本地模型等任意兼容格式。

## 工作流程

```
选择网卡 → 选择场景 → 开始抓包 → 本地规则检测 → 输出分析报告
                                              ↓
                                    需要深度分析？
                                         是 ↓
                                   配置 API Key
                                         ↓
                                   AI 深度分析 → 查看结论
```

## 项目结构

```
network-ai-analyzer/
├── src/
│   ├── gui.py          # 图形界面
│   ├── prototype.py    # 核心分析逻辑
│   └── ...
├── dist/               # 编译输出目录
├── build/              # 构建临时文件
├── requirements.txt    # Python 依赖
└── README.md
```

## License

MIT License
