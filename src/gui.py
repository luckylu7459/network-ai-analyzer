#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Network AI Analyzer - GUI Main
Based on Tkinter
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
import subprocess
import json
import os
from datetime import datetime
from typing import Dict, List, Optional

# 导入核心功能
from prototype import TsharkAnalyzer, format_ai_prompt_with_scenario, call_ai_analysis, fix_encoding

def open_config_dialog(root):
    """Open configuration dialog to set API settings"""
    import prototype
    
    dialog = tk.Toplevel(root)
    dialog.title("大模型 API 设置")
    dialog.geometry("580x400")
    dialog.resizable(False, False)
    
    # Load existing config
    config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.json')
    config = {}
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                config = json.load(f)
        except:
            pass
    
    # Header explanation
    header_frame = ttk.Frame(dialog)
    header_frame.pack(pady=(15, 5), padx=20, fill='x')
    ttk.Label(header_frame, text="支持接入任意兼容 OpenAI API 格式的大模型服务", 
              font=('Microsoft YaHei', 9, 'bold')).pack(anchor='w')
    ttk.Label(header_frame, text="包括：豆包 / Claude / 通义千问 / DeepSeek / 本地模型 等", 
              foreground='gray').pack(anchor='w')
    
    ttk.Separator(dialog, orient='horizontal').pack(fill='x', padx=20, pady=10)
    
    # API Endpoint
    ttk.Label(dialog, text="API 地址 (Endpoint) *").pack(pady=(10, 0), padx=25, anchor='w')
    endpoint_var = tk.StringVar(value=config.get('ark_api_endpoint', prototype.ARK_API_ENDPOINT))
    endpoint_entry = ttk.Entry(dialog, textvariable=endpoint_var, width=70)
    endpoint_entry.pack(pady=5, padx=25, fill='x')
    ttk.Label(dialog, text="完整URL，包含 /chat/completions 路径", 
              foreground='gray').pack(pady=(0, 10), padx=25, anchor='w')
    
    # API Key
    ttk.Label(dialog, text="API Key *").pack(pady=(5, 0), padx=25, anchor='w')
    apikey_var = tk.StringVar(value=config.get('ark_api_key', ''))
    apikey_entry = ttk.Entry(dialog, textvariable=apikey_var, width=70, show='*')
    apikey_entry.pack(pady=5, padx=25, fill='x')
    ttk.Label(dialog, text="从模型服务商的控制台获取，通常以 ep- 开头", 
              foreground='gray').pack(pady=(0, 10), padx=25, anchor='w')
    
    # Model
    ttk.Label(dialog, text="模型名称 (Model) *").pack(pady=(5, 0), padx=25, anchor='w')
    model_var = tk.StringVar(value=config.get('ark_model', prototype.ARK_MODEL))
    model_entry = ttk.Entry(dialog, textvariable=model_var, width=70)
    model_entry.pack(pady=5, padx=25, fill='x')
    ttk.Label(dialog, text="在控制台创建的推理接入点ID，例如 ep-xxx 或 ark-code-latest", 
              foreground='gray').pack(pady=(0, 15), padx=25, anchor='w')
    
    def save_config():
        endpoint = endpoint_var.get().strip()
        apikey = apikey_var.get().strip()
        model = model_var.get().strip()
        
        if not endpoint or not apikey or not model:
            messagebox.showwarning("提示", "请填写所有必填项（*为必填）")
            return
        
        new_config = {
            'ark_api_endpoint': endpoint,
            'ark_api_key': apikey,
            'ark_model': model,
        }
        try:
            with open(config_path, 'w', encoding='utf-8') as f:
                json.dump(new_config, f, ensure_ascii=False, indent=2)
            # Update global settings in prototype
            prototype.ARK_API_ENDPOINT = new_config['ark_api_endpoint']
            prototype.ARK_API_KEY = new_config['ark_api_key']
            prototype.ARK_MODEL = new_config['ark_model']
            messagebox.showinfo("成功", "API 设置已保存，配置将在下次AI分析时生效")
            dialog.destroy()
        except Exception as e:
            messagebox.showerror("错误", f"保存失败: {str(e)}")
    
    btn_frame = ttk.Frame(dialog)
    btn_frame.pack(pady=20)
    ttk.Button(btn_frame, text="保存", command=save_config, width=12).pack(side=tk.LEFT, padx=15)
    ttk.Button(btn_frame, text="取消", command=dialog.destroy, width=12).pack(side=tk.LEFT, padx=15)
    
    dialog.transient(root)
    dialog.grab_set()
    root.wait_window(dialog)


class NetworkAiAnalyzerGUI:
    """Network AI Analyzer GUI Main Window"""
    
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Network AI Analyzer - 网络故障智能抓包分析工具")
        self.root.geometry("1000x700")
        self.root.minsize(800, 500)
        
        # Load config
        self.config = self.load_config()
        
        # State
        self.analyzer: Optional[TsharkAnalyzer] = None
        self.interface_paths: List[str] = []
        self.interface_names: List[str] = []
        self.is_running = False
        self._selected_interface_index: int = -1  # 保存选中的网卡索引
        
        self.current_result: Optional[Dict] = None
        self.ai_result: Optional[str] = None
        
        # Load API settings from config
        import prototype
        if self.config.get('ark_api_endpoint', '').strip():
            prototype.ARK_API_ENDPOINT = self.config['ark_api_endpoint'].strip()
        if self.config.get('ark_api_key', '').strip():
            prototype.ARK_API_KEY = self.config['ark_api_key'].strip()
        if self.config.get('ark_model', '').strip():
            prototype.ARK_MODEL = self.config['ark_model'].strip()
        
        self._build_menu()
        self._build_ui()
        self.root.after(100, self._load_interfaces_async)
    
    def load_config(self) -> Dict:
        """Load config from json file"""
        config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.json')
        default_config = {}
        if os.path.exists(config_path):
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except:
                return default_config
        return default_config
    
    def _build_menu(self):
        """Build menu bar"""
        menubar = tk.Menu(self.root)
        filemenu = tk.Menu(menubar, tearoff=0)
        filemenu.add_command(label="API设置", command=lambda: open_config_dialog(self.root))
        filemenu.add_separator()
        filemenu.add_command(label="退出", command=self.root.quit)
        menubar.add_cascade(label="大模型配置", menu=filemenu)
        self.root.config(menu=menubar)
    
    def _build_ui(self):
        """Build user interface - simplified: remove statistics tab, everything in log"""
        self.root.grid_rowconfigure(0, weight=1)
        self.root.grid_columnconfigure(1, weight=3)
        
        # Left: control panel
        left_frame = ttk.Frame(self.root, width=300)
        left_frame.grid(row=0, column=0, sticky=tk.NS, padx=(5, 2), pady=5)
        left_frame.grid_rowconfigure(0, weight=1)
        
        # Right: result area - only two tabs: Log and AI Result
        right_frame = ttk.Frame(self.root)
        right_frame.grid(row=0, column=1, sticky=tk.NSEW, padx=(2, 5), pady=5)
        right_frame.grid_rowconfigure(0, weight=1)
        right_frame.grid_columnconfigure(0, weight=1)
        
        # ========== Left Control Panel ==========
        
        # 1. Interface Selection
        ttk.Label(left_frame, text="选择网卡", font=("微软雅黑", 10, "bold")).pack(anchor=tk.W, pady=(5, 2))
        
        self.interface_listbox = tk.Listbox(left_frame, height=6, selectmode=tk.SINGLE)
        self.interface_listbox.pack(fill=tk.X, expand=False, pady=(0, 5))
        self.interface_listbox.bind('<<ListboxSelect>>', self._on_interface_select)
        
        self.refresh_btn = ttk.Button(left_frame, text="刷新网卡列表", command=self._load_interfaces_async)
        self.refresh_btn.pack(fill=tk.X, pady=(0, 10))
        
        # 2. Capture Settings
        ttk.Label(left_frame, text="抓包设置", font=("微软雅黑", 10, "bold")).pack(anchor=tk.W, pady=(5, 2))
        
        ttk.Label(left_frame, text="抓包时长 (秒):").pack(anchor=tk.W)
        self.duration_var = tk.IntVar(value=10)
        duration_spin = ttk.Spinbox(left_frame, from_=1, to=300, textvariable=self.duration_var, width=10)
        duration_spin.pack(anchor=tk.W, pady=(0, 5))
        
        ttk.Label(left_frame, text="抓包过滤器 (可选):").pack(anchor=tk.W)
        self.filter_var = tk.StringVar()
        filter_entry = ttk.Entry(left_frame, textvariable=self.filter_var)
        filter_entry.pack(fill=tk.X, pady=(0, 5), anchor=tk.W)
        ttk.Label(left_frame, text="示例: vlan 100, port 80", foreground="gray").pack(anchor=tk.W)
        
        # NEW: Capture Scenario Selection - help AI better analyze
        ttk.Separator(left_frame, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=10)
        ttk.Label(left_frame, text="抓包场景", font=("微软雅黑", 10, "bold")).pack(anchor=tk.W, pady=(5, 2))
        ttk.Label(left_frame, text="(帮助AI判断流量模型，提升分析质量)", foreground="gray").pack(anchor=tk.W)

        # 预定义场景：name -> description（AI分析线索，对AI有实际指导价值）
        self.scenario_presets = {
            "【网络诊断】单机直连": "场景特征：本机直接连接网络或网关，无NAT隔离，流量以本机IP为核心。\n"
                                   "预期正常流量：TCP三次握手/四次断开、DNS查询（UDP 53）、HTTP/HTTPS（80/443）、可能的ARP请求。\n"
                                   "异常关注：外部IP主动连接本机、非标准端口流量、本机发出大量ICMP或异常协议",

            "【网络诊断】WiFi路由器出口": "场景特征：多设备通过NAT共享出口，流量经过路由器做地址转换，IP地址为内网私有段（192.168.x.x/10.x.x.x/172.16-31.x.x）。\n"
                                          "预期正常流量：各设备的HTTP/HTTPS上网流量、mDNS（本地发现）、SSDP（多播）、DHCP（首次入网）。\n"
                                          "异常关注：广播风暴（大量同一帧重复）、内网横向扫描、非标准端口的P2P流量",

            "【网络诊断】核心交换汇聚口": "场景特征：数据中心或大楼核心交换机的汇聚层镜像口，吞吐量大，多VLAN混杂，多方向流量交汇。\n"
                                        "预期正常流量：VLAN间路由、STP（BPDU）、OSPF/BGP等路由协议、企业业务系统（ERP/DB）流量。\n"
                                        "异常关注：大量广播/未知单播泛洪、TCP重传率异常高、带宽利用率突变",

            "【网络诊断】接入交换机端口": "场景特征：楼层接入交换机下联口，终端设备密集（PC/打印机/IP电话），二层流量为主。\n"
                                        "预期正常流量：ARP请求/响应、NetBIOS名称查询、LLMNR、DHCP续约、小量广播。\n"
                                        "异常关注：ARP请求过频（可能是ARP扫描）、大量广播帧、陌生MAC地址接入",

            "【安全分析】防火墙外侧入口": "场景特征：防火墙或边界网关外部可见口，直接暴露于互联网，攻击流量高发。\n"
                                        "预期正常流量：用户访问内网服务的入站HTTP/HTTPS、VPN隧道（UDP 500/4500）、DNS入站响应。\n"
                                        "异常关注：来自陌生IP的TCP SYN（端口扫描）、SMB/SSH/RDP暴力破解、异常协议出站（数据外传）、已知恶意IP连接",

            "【安全分析】服务器上联端口": "场景特征：服务器区边界端口，承载业务系统核心流量，是横向移动的主要目标。\n"
                                        "预期正常流量：HTTP/HTTPS业务访问、MySQL/PostgreSQL数据库连接、Redis/Memcached缓存访问、SSH管理连接。\n"
                                        "异常关注：异常时间段的密集连接（批量提取数据）、从服务器主动外连陌生IP、非标准端口的远程控制",

            "【安全分析】邮件服务器端口": "场景特征：邮件服务器相关端口，是社工攻击和数据外泄的高发通道。\n"
                                        "预期正常流量：SMTP（25/465/587）发送/中继、IMAP（143/993）拉取、POP3（110/995）收件。\n"
                                        "异常关注：向陌生域名大量发送（僵尸邮件）、邮件附件异常大（数据外带）、频繁IMAP登录失败",

            "【安全分析】数据库服务器端口": "场景特征：数据库端口直接暴露或通过应用服务器访问，是拖库攻击的核心目标。\n"
                                        "预期正常流量：MySQL(3306)/PostgreSQL(5432)/MSSQL(1433)的正常查询响应、应用服务器短连接。\n"
                                        "异常关注：直接暴露公网且无IP白巾、直连IP非应用服务器、大量SELECT全表查询、异常时间段的大量连接",

            "【业务分析】视频会议/直播出口": "场景特征：视频流出口带宽需求大，协议特殊（RTMP/HLS/WebRTC），延迟敏感。\n"
                                          "预期正常流量：RTMP(1935)推流、HLS分片传输(TCP 80/443)、WebRTC(DTLS/STUN/TURN)、高带宽TCP流。\n"
                                          "异常关注：带宽骤降（卡顿）、大量丢包/重传、非视频端口的大流量、会话建立异常",

            "【业务分析】ERP/CRM业务系统": "场景特征：企业核心业务系统，HTTP API为主，数据库交互频繁，用户行为规律。\n"
                                        "预期正常流量：HTTPS API调用、数据库同步（规则时段）、文件上传下载、SSO单点登录认证。\n"
                                        "异常关注：异常IP大量访问API、批量数据导出（深夜）、用户行为异常（异地登录）、接口响应时间突变",

            "【IoT物联网】智能设备网关": "场景特征：IoT设备通过网关接入网络，协议轻量（MQTT/CoAP），设备多但流量小。\n"
                                      "预期正常流量：MQTT(1883/8883)订阅发布、CoAP(5683)设备控制、少量HTTP REST查询、心跳保活。\n"
                                      "异常关注：设备突然不活跃或全量离线（平台故障）、陌生设备接入MQTT broker、流量突增（被控下发固件）",

            "【IoT物联网】门禁/监控专网": "场景特征：门禁或监控摄像头专网，设备IP固定，协议标准化（RTSP/onvif），流量持续稳定。\n"
                                        "预期正常流量：RTSP(554)视频流、ONVIF设备管理(80/8080)、FTP/TFTP录像提取、HTTP设备巡检。\n"
                                        "异常关注：摄像头离线/大量掉线、陌生IP访问摄像头管理界面、异常时段大量录像读取、HTTP API异常调用",

            "【自定义】自定义场景...": ""
        }

        self.scenario_options = list(self.scenario_presets.keys())
        self.scenario_var = tk.StringVar(value=self.scenario_options[0])

        # 场景选择下拉框
        self.scenario_combo = ttk.Combobox(left_frame, textvariable=self.scenario_var,
                                           values=self.scenario_options, state="readonly")
        self.scenario_combo.pack(fill=tk.X, pady=(0, 5))
        self.scenario_combo.bind('<<ComboboxSelected>>', self._on_scenario_change)

        # 自定义场景输入框（默认隐藏）
        self.custom_scenario_var = tk.StringVar()
        self.custom_scenario_entry = ttk.Entry(left_frame, textvariable=self.custom_scenario_var)
        self.custom_scenario_entry.pack(fill=tk.X, pady=(0, 5))
        self.custom_scenario_entry.pack_forget()  # 隐藏

        # 当前生效的场景描述（供AI使用）
        self._current_scenario_desc = ""
        
        # 3. Action Buttons
        ttk.Separator(left_frame, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=10)
        
        self.start_btn = ttk.Button(left_frame, text="开始抓包", command=self._start_capture)
        self.start_btn.pack(fill=tk.X, pady=(0, 5))
        
        self.stop_btn = ttk.Button(left_frame, text="停止", command=self._stop_capture, state=tk.DISABLED)
        self.stop_btn.pack(fill=tk.X, pady=(0, 5))
        
        # Separate AI analysis button
        self.ai_btn = ttk.Button(left_frame, text="AI深度分析", command=self._start_ai_analysis, state=tk.DISABLED)
        self.ai_btn.pack(fill=tk.X, pady=(0, 5))
        
        self.save_btn = ttk.Button(left_frame, text="保存结果", command=self._save_result, state=tk.DISABLED)
        self.save_btn.pack(fill=tk.X, pady=(0, 5))

        self.history_btn = ttk.Button(left_frame, text="历史记录", command=self._show_history_dialog)
        self.history_btn.pack(fill=tk.X, pady=(0, 5))

        # Status Display
        ttk.Separator(left_frame, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=10)
        ttk.Label(left_frame, text="状态", font=("微软雅黑", 10, "bold")).pack(anchor=tk.W)
        self.status_var = tk.StringVar(value="就绪")
        status_label = ttk.Label(left_frame, textvariable=self.status_var, foreground="blue")
        status_label.pack(anchor=tk.W, pady=(2, 0))
        
        # Progress bar for capture
        self.progress_var = tk.DoubleVar(value=0)
        self.progress_bar = ttk.Progressbar(left_frame, variable=self.progress_var, maximum=100, mode='determinate')
        self.progress_bar.pack(fill=tk.X, pady=(5, 0), ipady=5)
        
        # Countdown label
        self.countdown_var = tk.StringVar(value="")
        self.countdown_label = ttk.Label(left_frame, textvariable=self.countdown_var, font=("微软雅黑", 9))
        self.countdown_label.pack(anchor=tk.W, pady=(2, 0))
        
        # ========== Right Result Display - Simplified ==========
        
        # Notebook (tabs) - only two tabs
        notebook = ttk.Notebook(right_frame)
        notebook.pack(fill=tk.BOTH, expand=True)
        
        # Tab 1: Execution Log (includes capture log + statistics)
        log_frame = ttk.Frame(notebook)
        notebook.add(log_frame, text="执行日志")
        
        self.log_text = scrolledtext.ScrolledText(log_frame, wrap=tk.WORD, font=("Consolas", 9))
        self.log_text.pack(fill=tk.BOTH, expand=True)
        
        # Tab 2: AI Result
        result_frame = ttk.Frame(notebook)
        notebook.add(result_frame, text="AI分析结果")
        
        self.result_text = scrolledtext.ScrolledText(result_frame, wrap=tk.WORD, font=("微软雅黑", 10))
        self.result_text.pack(fill=tk.BOTH, expand=True)
    
    def _log(self, message: str):
        """Add log message - schedule on main thread to avoid freezing"""
        def update_ui():
            timestamp = datetime.now().strftime("%H:%M:%S")
            self.log_text.insert(tk.END, "[{timestamp}] {message}\n".format(timestamp=timestamp, message=message))
            self.log_text.see(tk.END)
        self.root.after(0, update_ui)
    
    def _log_stats(self, result: Dict):
        """Output full statistics and analysis summary to log - 新版数据结构"""
        self._log("=" * 60)
        self._log("【1】抓包信息")
        interface = fix_encoding(result['interface']) if result['interface'] else ""
        self._log(f"  网卡: {interface}")
        self._log(f"  时长: {result['duration']} 秒")
        filter_val = result.get('filter')
        filter_text = fix_encoding(filter_val) if filter_val else "无"
        self._log(f"  过滤器: {filter_text}")
        temp_file = fix_encoding(result.get('temp_file', '')) if result.get('temp_file') else ""
        self._log(f"  临时文件: {temp_file}")
        self._log(f"  文件大小: {result.get('file_size', 0):,} bytes")
        self._log(f"  抓包场景: {self.scenario_var.get()}")
        if self._current_scenario_desc:
            self._log(f"  场景说明: {self._current_scenario_desc[:60]}...")
        self._log("")
        
        # 统计摘要
        summary = result.get('summary', {})
        self._log("【2】统计摘要")
        self._log(f"  总数据包: {summary.get('total_packets', 0):,}")
        self._log(f"  检测协议: {summary.get('total_protocols', 0)} 种")
        self._log(f"  IP会话: {summary.get('total_conversations', 0)} 对")
        self._log(f"  异常总数: {summary.get('total_anomalies', 0)}")
        if summary.get('critical_count', 0) > 0:
            self._log(f"    🔴 严重: {summary.get('critical_count', 0)}")
        if summary.get('warning_count', 0) > 0:
            self._log(f"    🟠 警告: {summary.get('warning_count', 0)}")
        if summary.get('info_count', 0) > 0:
            self._log(f"    🔵 提示: {summary.get('info_count', 0)}")
        self._log("")
        
        # 协议分布
        self._log("【3】协议分布 TOP 15")
        proto_stats = result.get('protocol_stats', [])
        if proto_stats:
            # 按包数排序
            sorted_stats = sorted(proto_stats, key=lambda x: x['packets'], reverse=True)[:15]
            for i, s in enumerate(sorted_stats, 1):
                proto = fix_encoding(s['protocol'])
                percent = s.get('percent', 0)
                bar = "█" * int(percent / 5) + "░" * (20 - int(percent / 5))
                self._log(f"  {i:2d}. {proto:<12} {s['packets']:>8,} 包  {bar} {percent:5.1f}%")
        else:
            self._log("  (无协议数据)")
        self._log("")
        
        # TOP会话
        self._log("【4】流量TOP会话")
        top_convs = result.get('top_conversations', [])
        if top_convs:
            for i, c in enumerate(top_convs, 1):
                src_ip = fix_encoding(c.get('src_ip', ''))
                dst_ip = fix_encoding(c.get('dst_ip', ''))
                packets = c.get('packets', 0)
                bytes_count = c.get('bytes', 0)
                bps = c.get('bps', 0)
                
                # 格式化
                bytes_str = self._format_bytes(bytes_count)
                bps_str = self._format_bps(bps)
                
                info_parts = [f"{src_ip} → {dst_ip}", f"{packets:,}包", bytes_str, bps_str]
                if c.get('ports'):
                    info_parts.append(f"端口:{c['ports']}")
                if c.get('protocols'):
                    info_parts.append(f"协议:{','.join(c['protocols'])}")
                
                self._log(f"  {i:2d}. " + " | ".join(info_parts))
        else:
            self._log("  (无会话数据)")
        self._log("")
        
        # 异常检测
        anomalies = result.get('anomalies', [])
        if anomalies:
            self._log("【5】🚨 异常检测结果")
            level_icons = {"critical": "🔴", "warning": "🟠", "info": "🔵"}
            level_names = {"critical": "严重", "warning": "警告", "info": "提示"}
            
            for a in anomalies:
                icon = level_icons.get(a.get('level', ''), "⚪")
                name = level_names.get(a.get('level', ''), "未知")
                title = fix_encoding(a.get('title', ''))
                desc = fix_encoding(a.get('description', ''))
                self._log(f"  {icon} [{name}] {title}")
                if desc:
                    self._log(f"      {desc}")
                detail = a.get('detail', '')
                if detail:
                    self._log(f"      详情: {detail}")
                self._log("")
        else:
            self._log("【5】✅ 异常检测结果")
            self._log("  未检测到明显异常")
            self._log("")
        
        # 结论
        self._log("【6】📊 本地分析结论")
        if not anomalies:
            self._log("  ✅ 流量正常，无明确异常")
        elif summary.get('critical_count', 0) > 0:
            self._log(f"  🔴 检测到 {summary.get('critical_count', 0)} 项严重异常，需要重点关注！")
            self._log("  严重异常列表：")
            for a in anomalies:
                if a.get('level') == 'critical':
                    title = fix_encoding(a.get('title', ''))
                    self._log(f"    • {title}")
                    desc = fix_encoding(a.get('description', ''))
                    if desc:
                        self._log(f"      {desc}")
                    detail = a.get('detail', '')
                    if detail:
                        self._log(f"      原因: {detail}")
                    suggestion = a.get('suggestion', '')
                    if suggestion:
                        self._log(f"      建议: {suggestion}")
                    self._log("")
        elif summary.get('warning_count', 0) > 0:
            self._log(f"  🟠 检测到 {summary.get('warning_count', 0)} 项可疑，请关注")
            for a in anomalies[:3]:  # 只显示前3个警告
                if a.get('level') == 'warning':
                    title = fix_encoding(a.get('title', ''))
                    self._log(f"    • {title}")
        else:
            self._log(f"  🔵 检测到 {len(anomalies)} 项提示信息")
        
        self._log("")
        self._log("=" * 60)
        self._log("抓包和初步分析完成，建议点击「AI深度分析」获取更详细结论")
    
    def _load_interfaces_async(self):
        """Async load interface list, avoid blocking UI thread"""
        self._log("正在获取网卡列表...")
        self.status_var.set("正在获取网卡列表...")
        self.refresh_btn.config(state=tk.DISABLED)
        
        def load_thread():
            try:
                analyzer = TsharkAnalyzer()
                interfaces = analyzer.list_interfaces()
                
                self.interface_paths = []
                self.interface_names = []
                for iface in interfaces:
                    self.interface_paths.append(iface["device_path"])
                    # Already fixed encoding inside list_interfaces
                    self.interface_names.append(iface["display_name"])
                
                # Update UI in main thread
                self.root.after(0, lambda: self._update_interface_list(len(interfaces)))
                self.analyzer = analyzer
                
            except Exception as e:
                error_msg = f"获取网卡列表失败:\n{str(e)}\n\n请检查:\n1. Wireshark 是否已安装?\n2. TSHARK_PATH 配置是否正确?\n当前路径: {prototype.TSHARK_PATH}"
                self.root.after(0, lambda: self._handle_load_error(error_msg))
            finally:
                self.root.after(0, lambda: self.refresh_btn.config(state=tk.NORMAL))
        
        thread = threading.Thread(target=load_thread)
        thread.daemon = True
        thread.start()
    
    def _update_interface_list(self, count: int):
        """Update interface list UI"""
        self.interface_listbox.delete(tk.END)
        for name in self.interface_names:
            self.interface_listbox.insert(tk.END, name)
        
        self._log(f"找到 {count} 个网卡")
        self.status_var.set(f"就绪 - 找到 {count} 个网卡")
    
    def _handle_load_error(self, error_msg: str):
        """Handle load error"""
        messagebox.showerror("错误", error_msg)
        self._log(f"错误: {error_msg}")
        self.status_var.set("错误")
    
    def _on_interface_select(self, event):
        """Interface selected event"""
        selection = self.interface_listbox.curselection()
        if selection:
            self._selected_interface_index = selection[0]
            display_name = self.interface_names[selection[0]]
            self._log(f"选择网卡: {display_name}")

    def _on_scenario_change(self, event=None):
        """Handle scenario selection change - show custom input if needed"""
        selected = self.scenario_var.get()

        # 显示/隐藏自定义输入框
        if selected == "【自定义】自定义场景...":
            self.custom_scenario_entry.pack(fill=tk.X, pady=(0, 5))  # 显示
            self.custom_scenario_entry.focus()
        else:
            self.custom_scenario_entry.pack_forget()  # 隐藏

        # 更新场景描述
        self._update_scenario_desc()

        # 恢复网卡选中状态（防止切换场景时丢失）
        if self._selected_interface_index >= 0:
            self.interface_listbox.selection_clear(0, tk.END)
            self.interface_listbox.selection_set(self._selected_interface_index)

    def _update_scenario_desc(self):
        """Update current scenario description based on selection"""
        selected = self.scenario_var.get()

        if selected == "【自定义】自定义场景...":
            custom_text = self.custom_scenario_var.get().strip()
            if custom_text:
                self._current_scenario_desc = f"【自定义场景】{custom_text}"
            else:
                self._current_scenario_desc = ""
        else:
            self._current_scenario_desc = self.scenario_presets.get(selected, "")

        self._log(f"选择场景: {selected}")
        if self._current_scenario_desc:
            self._log(f"场景说明: {self._current_scenario_desc[:50]}...")
    
    def _start_capture(self):
        """Start capture only (no AI yet) - saves token"""
        selection = self.interface_listbox.curselection()
        if not selection:
            messagebox.showwarning("警告", "请先选择一个网卡")
            return
        
        if self.is_running:
            messagebox.showwarning("警告", "已有任务正在运行")
            return
        
        if self.analyzer is None:
            messagebox.showerror("错误", "分析器未初始化，请先等待网卡加载完成或刷新网卡")
            return
        
        index = selection[0]
        interface = self.interface_paths[index]
        duration = self.duration_var.get()
        filter_str = self.filter_var.get().strip() or None
        
        # Clear previous result
        self.result_text.delete(1.0, tk.END)
        self.log_text.delete(1.0, tk.END)
        self.current_result = None
        self.ai_result = None
        self.ai_btn.config(state=tk.DISABLED)
        self.save_btn.config(state=tk.DISABLED)
        
        # Run in background thread
        self.is_running = True
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.status_var.set("正在抓包...")
        
        thread = threading.Thread(target=self._capture_thread, args=(interface, duration, filter_str))
        thread.daemon = True
        thread.start()
    
    def _capture_thread(self, interface: str, duration: int, filter_str):
        """Background capture thread - capture + auto anomaly detection, output stats to log"""
        try:
            if 0 <= self.interface_paths.index(interface) < len(self.interface_names):
                display_name = self.interface_names[self.interface_paths.index(interface)]
                self._log(f"开始抓包 - 网卡: {display_name}")
            self._log(f"抓包时长: {duration} 秒")
            self._log(f"抓包场景: {self.scenario_var.get()}")
            if filter_str:
                self._log(f"过滤器: {filter_str}")
            
            # Start progress update thread
            self.root.after(0, lambda: self._update_capture_progress(0, duration))
            
            result = self.analyzer.capture_and_analyze(interface, duration, filter_str)
            self.current_result = result
            
            # Output all statistics and anomalies directly to log (integrated)
            self.root.after(0, lambda: self._log_stats(result))
            
            self._log(f"✓ 抓包和初步分析完成")
            self.root.after(0, self._capture_complete)
            
        except Exception as e:
            self._log(f"✗ 抓包失败: {str(e)}")
            self.root.after(0, lambda: messagebox.showerror("错误", f"抓包失败: {str(e)}"))
            self.root.after(0, self._capture_complete)
    
    def _update_capture_progress(self, elapsed: int, total: int):
        """Update progress bar and countdown during capture"""
        remaining = max(0, total - elapsed)
        percent = (elapsed / total * 100) if total > 0 else 0
        
        self.progress_var.set(percent)
        self.countdown_var.set(f"剩余时间: {remaining} 秒 ({percent:.0f}%)")
        self.status_var.set(f"正在抓包... {percent:.0f}%")
        
        if elapsed < total and self.is_running:
            # Schedule next update after 1 second
            self.root.after(1000, lambda: self._update_capture_progress(elapsed + 1, total))
        else:
            self.progress_var.set(100)
            self.countdown_var.set("抓包完成!")
            self.status_var.set("正在分析...")
    
    def _capture_complete(self):
        """Capture completed, enable AI button"""
        self.is_running = False
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.progress_var.set(0)
        self.countdown_var.set("")
        if self.current_result:
            self.ai_btn.config(state=tk.NORMAL)
            self._save_to_history()  # 自动保存到历史记录
        self.status_var.set("抓包完成，请点击「AI深度分析」进行深度分析")
    
    def _start_ai_analysis(self):
        """SEPARATED: Start AI analysis only when user clicks button - save token"""
        if not self.current_result:
            messagebox.showwarning("警告", "请先完成抓包")
            return

        if self.is_running:
            messagebox.showwarning("警告", "已有任务正在运行")
            return

        # 更新场景描述（确保自定义场景已获取）
        self._update_scenario_desc()

        # 构造AI分析用的场景描述
        scenario_name = self.scenario_var.get()
        if scenario_name == "【自定义】自定义场景...":
            scenario_for_ai = self._current_scenario_desc if self._current_scenario_desc else "自定义抓包场景"
        else:
            # 使用场景名称+描述
            desc = self._current_scenario_desc
            scenario_for_ai = f"{scenario_name}\n{desc}" if desc else scenario_name

        self.is_running = True
        self.ai_btn.config(state=tk.DISABLED)
        self.start_btn.config(state=tk.DISABLED)

        # Start AI loading animation
        self._log("正在上传数据并等待AI分析，请稍候...")
        self._start_ai_loading_animation()

        thread = threading.Thread(target=self._ai_thread, args=(scenario_for_ai,))
        thread.daemon = True
        thread.start()
    
    def _start_ai_loading_animation(self):
        """Show animated loading indicator for AI analysis"""
        self.ai_loading_step = 0
        self.ai_loading_active = True
        self._update_ai_loading()
    
    def _update_ai_loading(self):
        """Update AI loading animation"""
        if not self.ai_loading_active:
            return
        
        spinner = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧']
        dots = '.' * (self.ai_loading_step % 4)
        self.status_var.set(f"AI分析中{dots} {spinner[self.ai_loading_step % len(spinner)]}")
        
        if self.ai_loading_step < 120:  # Max 2 minutes
            self.ai_loading_step += 1
            self.root.after(500, self._update_ai_loading)
        else:
            self.status_var.set("AI分析超时，请重试")
            self.ai_loading_active = False
    
    def _ai_thread(self, scenario: str):
        """Background AI analysis thread - with scenario info"""
        try:
            import prototype
            prompt = prototype.format_ai_prompt_with_scenario(self.current_result, scenario)
            ai_result = prototype.call_ai_analysis(
                prompt,
                prototype.ARK_API_ENDPOINT,
                prototype.ARK_API_KEY,
                prototype.ARK_MODEL
            )
            self.ai_result = ai_result
            
            # Stop loading animation
            self.ai_loading_active = False
            
            # Show AI result
            self.root.after(0, lambda: self._show_ai_result(ai_result))
            
            self._log("✓ AI分析完成，请切换到「AI分析结果」标签查看")
            self.root.after(0, self._analysis_complete)
            
        except Exception as e:
            # Stop loading animation
            self.ai_loading_active = False
            self._log(f"✗ AI分析失败: {str(e)}")
            self.root.after(0, lambda: messagebox.showerror("错误", f"AI分析失败: {str(e)}"))
            self.root.after(0, self._analysis_complete)
    
    def _analysis_complete(self):
        """AI analysis completed"""
        self.is_running = False
        self.ai_btn.config(state=tk.NORMAL)
        self.start_btn.config(state=tk.NORMAL)
        self.status_var.set("分析完成")
        if self.current_result and self.ai_result:
            self.save_btn.config(state=tk.NORMAL)
        self.status_var.set("分析完成")
    
    def _stop_capture(self):
        """Stop capture"""
        self.is_running = False
        self.status_var.set("已停止")
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        if self.current_result:
            self.ai_btn.config(state=tk.NORMAL)
    
    def _show_ai_result(self, result: str):
        """Display AI analysis result"""
        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, result)
    
    def _format_bytes(self, bytes_count: int) -> str:
        """格式化字节数"""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if abs(bytes_count) < 1024:
                return f"{bytes_count:.1f} {unit}"
            bytes_count /= 1024
        return f"{bytes_count:.1f} TB"
    
    def _format_bps(self, bps: float) -> str:
        """格式化比特率"""
        if abs(bps) < 1000:
            return f"{bps:.0f} bps"
        elif abs(bps) < 1000 * 1000:
            return f"{bps/1000:.1f} Kbps"
        elif abs(bps) < 1000 * 1000 * 1000:
            return f"{bps/1000/1000:.1f} Mbps"
        else:
            return f"{bps/1000/1000/1000:.2f} Gbps"
    
    def _save_result(self):
        """Save result to json file"""
        if not self.current_result:
            return

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"network_analysis_{timestamp}.json"

        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON文件", "*.json"), ("文本文件", "*.txt"), ("所有文件", "*.*")],
            initialfile=default_name
        )

        if not file_path:
            return

        try:
            output = {
                "analysis_result": self.current_result,
                "ai_analysis": self.ai_result,
                "scenario": self.scenario_var.get(),
                "scenario_desc": self._current_scenario_desc,
                "timestamp": datetime.now().isoformat()
            }

            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(output, f, ensure_ascii=False, indent=2)

            self._log(f"✓ 结果已保存: {file_path}")
            messagebox.showinfo("成功", f"结果已保存到:\n{file_path}")

        except Exception as e:
            messagebox.showerror("错误", f"保存失败: {str(e)}")

    # ========== 历史记录功能 ==========

    def _get_history_dir(self) -> str:
        """Get history directory path"""
        hist_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'history')
        if not os.path.exists(hist_dir):
            os.makedirs(hist_dir)
        return hist_dir

    def _save_to_history(self):
        """Auto-save current result to history"""
        if not self.current_result:
            return
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"capture_{timestamp}.json"
            filepath = os.path.join(self._get_history_dir(), filename)
            output = {
                "analysis_result": self.current_result,
                "ai_analysis": self.ai_result,
                "scenario": self.scenario_var.get(),
                "scenario_desc": self._current_scenario_desc,
                "timestamp": datetime.now().isoformat()
            }
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(output, f, ensure_ascii=False, indent=2)
            self._log(f"✓ 已自动保存到历史记录")
        except Exception:
            pass  # 静默失败，不干扰正常流程

    def _show_history_dialog(self):
        """Show history list dialog"""
        hist_dir = self._get_history_dir()
        files = sorted([f for f in os.listdir(hist_dir) if f.endswith('.json')], reverse=True)

        if not files:
            messagebox.showinfo("历史记录", "暂无历史记录，请先完成一次抓包")
            return

        dialog = tk.Toplevel(self.root)
        dialog.title("历史记录对比")
        dialog.geometry("800x500")
        dialog.transient(self.root)

        # 左侧：历史列表
        left = ttk.Frame(dialog)
        left.pack(side=tk.LEFT, fill=tk.BOTH, padx=10, pady=10)

        ttk.Label(left, text="选择两条记录对比：", font=("微软雅黑", 10, "bold")).pack(anchor=tk.W)

        list_frame = ttk.Frame(left)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=5)

        scrollbar = ttk.Scrollbar(list_frame)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        listbox = tk.Listbox(list_frame, selectmode=tk.EXTENDED, height=20,
                             font=("微软雅黑", 9), yscrollcommand=scrollbar.set)
        listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.config(command=listbox.yview)

        history_items = []
        for f in files:
            try:
                with open(os.path.join(hist_dir, f), 'r', encoding='utf-8') as fp:
                    data = json.load(fp)
                    ts = data.get('timestamp', f.replace('capture_', '').replace('.json', ''))
                    scenario = data.get('scenario', '未知场景')[:25]
                    total = data.get('analysis_result', {}).get('total_packets', 0)
                    label = f"{ts[5:16]} | {scenario} | {total}包"
                    history_items.append((f, data))
            except:
                continue

        for label, _ in history_items:
            pass

        for item in history_items:
            f, data = item
            ts = data.get('timestamp', '')[:16]
            scenario = data.get('scenario', '未知')[:20]
            total = data.get('analysis_result', {}).get('total_packets', 0)
            listbox.insert(tk.END, f"{ts}  {scenario}  {total}包")

        # 右侧：对比结果
        right = ttk.Frame(dialog)
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10), pady=10)

        ttk.Label(right, text="对比结果", font=("微软雅黑", 10, "bold")).pack(anchor=tk.W)

        result_text = scrolledtext.ScrolledText(right, wrap=tk.WORD, font=("微软雅黑", 9))
        result_text.pack(fill=tk.BOTH, expand=True)

        def do_compare():
            selection = listbox.curselection()
            if len(selection) != 2:
                messagebox.showwarning("提示", "请在列表中选择两条记录（按住Ctrl多选）")
                return
            idx1, idx2 = selection[0], selection[1]
            _, data1 = history_items[idx1]
            _, data2 = history_items[idx2]
            report = self._compare_two_records(data1, data2)
            result_text.delete('1.0', tk.END)
            result_text.insert('1.0', report)

        btn_frame = ttk.Frame(left)
        btn_frame.pack(pady=5)
        ttk.Button(btn_frame, text="对比", command=do_compare).pack()

        dialog.grab_set()

    def _compare_two_records(self, data1: dict, data2: dict) -> str:
        """Generate comparison report between two history records"""
        r1 = data1.get('analysis_result', {})
        r2 = data2.get('analysis_result', {})

        ts1 = data1.get('timestamp', '')[:19]
        ts2 = data2.get('timestamp', '')[:19]
        scenario1 = data1.get('scenario', '未知')
        scenario2 = data2.get('scenario', '未知')

        p1 = {p['protocol']: p for p in r1.get('protocol_stats', [])}
        p2 = {p['protocol']: p for p in r2.get('protocol_stats', [])}

        all_protocols = set(p1.keys()) | set(p2.keys())

        lines = []
        lines.append("=" * 60)
        lines.append("历史记录对比报告")
        lines.append("=" * 60)
        lines.append(f"\n记录A：{ts1}\n场景：{scenario1}")
        lines.append(f"记录B：{ts2}\n场景：{scenario2}")
        lines.append("")

        # 总体对比
        total1 = r1.get('total_packets', 0)
        total2 = r2.get('total_packets', 0)
        bytes1 = r1.get('total_bytes', 0)
        bytes2 = r2.get('total_bytes', 0)
        lines.append("【总体流量对比】")
        lines.append(f"  总包数：A={total1:,}  B={total2:,}  变化={self._diff_pct(total1, total2)}")
        lines.append(f"  总字节：A={self._format_bytes(bytes1)}  B={self._format_bytes(bytes2)}")
        lines.append("")

        # 协议分布对比
        lines.append("【协议分布对比】")
        lines.append(f"  {'协议':<12} {'A包数':>10} {'B包数':>10} {'变化':>10}")
        lines.append(f"  {'-'*44}")
        for proto in sorted(all_protocols):
            c1 = p1.get(proto, {}).get('packets', 0)
            c2 = p2.get(proto, {}).get('packets', 0)
            diff = self._diff_pct(c1, c2)
            marker = "🔺" if c2 > c1 * 1.5 else ("🔻" if c2 < c1 * 0.5 else "  ")
            lines.append(f"  {proto:<12} {c1:>10,} {c2:>10,} {marker}{diff:>8}")

        lines.append("")

        # 异常对比
        anom1 = r1.get('anomalies', [])
        anom2 = r2.get('anomalies', [])

        titles1 = set(a.get('title', '') for a in anom1)
        titles2 = set(a.get('title', '') for a in anom2)
        new_anom = titles2 - titles1
        gone_anom = titles1 - titles2

        lines.append("【异常变化】")
        lines.append(f"  记录A异常数：{len(anom1)}")
        lines.append(f"  记录B异常数：{len(anom2)}")
        if gone_anom:
            lines.append(f"  🔴 消失的异常：{', '.join(gone_anom)}")
        if new_anom:
            lines.append(f"  🆕 新增异常：{', '.join(new_anom)}")
        if not gone_anom and not new_anom:
            lines.append("  无变化")
        lines.append("")

        # top会话对比
        convs1 = {c['src_ip'] + '<->' + c['dst_ip']: c for c in r1.get('top_conversations', [])[:5]}
        convs2 = {c['src_ip'] + '<->' + c['dst_ip']: c for c in r2.get('top_conversations', [])[:5]}
        all_conv_keys = set(convs1.keys()) | set(convs2.keys())

        lines.append("【主要会话变化】")
        for key in sorted(all_conv_keys):
            c1 = convs1.get(key, {}).get('packets', 0)
            c2 = convs2.get(key, {}).get('packets', 0)
            if c1 or c2:
                diff = self._diff_pct(c1, c2)
                lines.append(f"  {key}: A={c1} B={c2} 变化={diff}")

        lines.append("")
        lines.append("=" * 60)
        return "\n".join(lines)

    def _diff_pct(self, a: int, b: int) -> str:
        """Calculate percentage difference"""
        if a == 0:
            return "+∞%" if b > 0 else "0%"
        diff = (b - a) / a * 100
        sign = "+" if diff > 0 else ""
        return f"{sign}{diff:.1f}%"


def main():
    """Main Entry"""
    root = tk.Tk()
    
    # Set style
    style = ttk.Style()
    
    # Try different themes
    try:
        style.theme_use('vista')
    except:
        try:
            style.theme_use('winnative')
        except:
            pass
    
    app = NetworkAiAnalyzerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
