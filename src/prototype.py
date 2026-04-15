#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Network AI Analyzer - Python prototype verification
Based on tshark capture, extract statistics, call AI analysis
"""

import subprocess
import json
import sys
import os
import argparse
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import urllib.request
import urllib.error
import re

# ============ Configuration ============
# Configure your tshark path (default Windows installation path)
TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"

# AI API configuration - Direct Doubao ARK API
# You need to fill in your own API key below
# Get API key from: https://www.volcengine.com/product/doubao
ARK_API_ENDPOINT = "https://ark.cn-beijing.volces.com/api/v3/chat/completions"
ARK_API_KEY = "your-ark-api-key-here"  # !!! REPLACE THIS WITH YOUR OWN API KEY !!!
ARK_MODEL = "ep-xxxxxxxxxxxxxxxxxxxxxxxxxxxx"


def fix_encoding(text: str) -> str:
    """Fix Windows Chinese encoding: GBK mis-decoded as Latin-1
    
    Only fix if the text contains obvious garbled characters.
    """
    if not text:
        return text
    
    # Check if text contains garbled characters (common Latin-1 misinterpretation of GBK)
    # Garbled Chinese characters typically contain � or specific Latin-1 byte sequences
    if '�' in text or any(ord(c) > 127 and ord(c) < 256 for c in text):
        try:
            # Try to recover: incorrectly decoded GBK as Latin-1
            return text.encode('latin-1').decode('gbk')
        except:
            try:
                return text.encode('utf-8').decode('gbk')
            except:
                return text
    
    return text


class TsharkAnalyzer:
    """tshark call wrapper"""
    
    def __init__(self, tshark_path: str = TSHARK_PATH):
        self.tshark_path = tshark_path
        self._check_tshark()
    
    def _check_tshark(self):
        """Check if tshark is available"""
        try:
            result = subprocess.run(
                [self.tshark_path, "--version"],
                capture_output=True,
                timeout=5
            )
            stdout = fix_encoding(result.stdout.decode())
            stderr = fix_encoding(result.stderr.decode())
            if result.returncode != 0:
                raise Exception(f"tshark check failed: {stderr}")
            print(f"[OK] tshark available: {stdout.splitlines()[0]}")
        except FileNotFoundError:
            raise Exception(f"tshark not found, please check path: {self.tshark_path}\nTip: Please install Wireshark first, https://www.wireshark.org/download.html\nWireshark安装默认包含tshark")
        except Exception as e:
            raise Exception(f"tshark check exception: {str(e)}")
    
    def list_interfaces(self) -> List[Dict]:
        """List all available network interfaces"""
        result = subprocess.run(
            [self.tshark_path, "-D"],
            capture_output=True
        )
        if result.returncode != 0:
            return []
        
        # 尝试多种编码
        raw_bytes = result.stdout
        for encoding in ['utf-8', 'gbk', 'gb2312', 'cp936', 'latin-1']:
            try:
                stdout = raw_bytes.decode(encoding)
                break
            except (UnicodeDecodeError, AttributeError):
                continue
        else:
            stdout = raw_bytes.decode('utf-8', errors='replace')
        
        interfaces = []
        for line in stdout.strip().splitlines():
            # Format similar to: "1. \Device\NPF_{UUID} (WLAN)"
            parts = line.split('.', 1)
            if len(parts) >= 2:
                rest = parts[1].strip()
                # Find the first opening parenthesis, device path before that, display name inside parentheses
                paren_start = rest.find('(')
                paren_end = rest.rfind(')')
                if paren_start > 0 and paren_end > paren_start:
                    device_path = rest[:paren_start].strip()
                    display_name = rest[paren_start+1:paren_end].strip()
                    interfaces.append({
                        "device_path": device_path,
                        "display_name": fix_encoding(display_name)
                    })
                else:
                    device_path = rest
                    display_name = device_path
                    interfaces.append({
                        "device_path": device_path,
                        "display_name": fix_encoding(display_name)
                    })
        return interfaces
    
    def _run_tshark_command(self, args: List[str], timeout: int = 60) -> str:
        """Run tshark command and return stdout"""
        result = subprocess.run(
            [self.tshark_path] + args,
            capture_output=True,
            timeout=timeout
        )
        if result.returncode != 0:
            stderr = fix_encoding(result.stderr.decode())
            raise Exception(f"tshark command failed: {stderr}")
        return fix_encoding(result.stdout.decode())
    
    def _get_protocol_stats(self, pcap_file: str) -> List[Dict]:
        """Extract protocol distribution statistics from pcap file
        
        解析 tshark -q -z io,phs 的树形输出格式
        """
        stats = []
        
        try:
            # 使用 io,phs 获取协议分层统计
            phs_output = self._run_tshark_command([
                "-r", pcap_file,
                "-q", "-z", "io,phs"
            ])
            

            
            # 解析树形格式：
            # frame                                    frames:2281 bytes:376627
            #   eth                                    frames:2281 bytes:376627
            #     ip                                   frames:2275 bytes:376129
            #       tcp                                frames:78 bytes:6933
            
            protocol_map = {}
            total_packets = 0
            
            for line in phs_output.splitlines():
                line = line.rstrip()
                if not line or line.startswith("=") or "frames:" not in line:
                    continue
                
                # 计算缩进空格数
                stripped = line.lstrip()
                indent = len(line) - len(stripped)
                
                # 获取协议名（第一个单词）
                parts = stripped.split()
                if not parts:
                    continue
                proto_name = parts[0].strip()
                
                # 跳过基础层和 generic 标签
                if proto_name in ['', 'Filter:', 'Protocol'] or proto_name.startswith('<'):
                    continue
                
                # 解析 frames:xxx bytes:yyy
                frames_match = re.search(r'frames:(\d+)', line)
                bytes_match = re.search(r'bytes:(\d+)', line)
                
                if frames_match:
                    packets = int(frames_match.group(1))
                    bytes_count = int(bytes_match.group(1)) if bytes_match else 0
                    
                    # 统计非底层协议（跳过 frame, eth, data, ieee1905）
                    if proto_name not in ['frame', 'eth', 'data', 'ieee1905', 'ipv6']:
                        total_packets += packets
                        protocol_map[proto_name] = {
                            "packets": packets, 
                            "bytes": bytes_count
                        }

            

            
            # 转换为 stats 格式
            if protocol_map and total_packets > 0:
                for proto, data in sorted(protocol_map.items(), key=lambda x: x[1]["packets"], reverse=True):
                    percent = round(data["packets"] / total_packets * 100, 2)
                    stats.append({
                        "protocol": proto,
                        "packets": data["packets"],
                        "bytes": data.get("bytes", 0),
                        "percent": percent
                    })
            

            
        except Exception as e:
            print(f"[!] Warning: Failed to get protocol stats: {e}")
        
        return stats
    
    def _get_top_conversations(self, pcap_file: str, top_n: int = 10) -> List[Dict]:
        """Extract top IP conversations
        
        获取流量最大的IP会话对，包括：
        - 源IP、目标IP
        - 数据包数量
        - 总字节数
        - 持续时间
        - 协议类型
        """
        conversations = []
        
        try:
            # 使用 conv,ip 获取IP会话
            output = self._run_tshark_command([
                "-r", pcap_file,
                "-q", "-z", "conv,ip"
            ])
            

            print(output[:800] if len(output) > 800 else output)
            
            parsed_count = 0
            for line in output.strip().splitlines():
                line = line.strip()
                if not line or line.startswith("=") or not ("<->" in line or "<->" in line):
                    continue
                
                # 尝试多种解析方式
                src_ip = dst_ip = None
                packets = bytes_count = 0
                duration = 1.0
                
                # 方式1: 标准格式 "IP1 <-> IP2  N packets, M bytes, Xs"
                match = re.match(
                    r'([\d.:a-fA-F]+)\s*<->\s*([\d.:a-fA-F]+)\s+(\d+)\s+packets?,\s*(\d+)\s+bytes,\s*([\d.]+)([smhd])?',
                    line
                )
                if match:
                    src_ip = match.group(1)
                    dst_ip = match.group(2)
                    packets = int(match.group(3))
                    bytes_count = int(match.group(4))
                    duration_val = float(match.group(5))
                    unit = match.group(6)
                    if unit == 'm':
                        duration = duration_val * 60
                    elif unit == 'h':
                        duration = duration_val * 3600
                    elif unit == 'd':
                        duration = duration_val * 86400
                    else:
                        duration = duration_val
                
                # 方式2: 带协议标记 "TCP 192.168.1.1 <-> 192.168.1.2 ..."
                if not src_ip:
                    match2 = re.search(
                        r'([\d.]+)\s*<->\s*([\d.]+)\s+(\d+)\s+(\d+)',
                        line
                    )
                    if match2:
                        src_ip = match2.group(1)
                        dst_ip = match2.group(2)
                        packets = int(match2.group(3))
                        bytes_count = int(match2.group(4))
                        # 尝试找持续时间
                        dur_match = re.search(r'([\d.]+)([smhd])', line)
                        if dur_match:
                            duration = float(dur_match.group(1))
                            if dur_match.group(2) == 'm':
                                duration *= 60
                            elif dur_match.group(2) == 'h':
                                duration *= 3600
                
                # 方式3: 管道符分隔
                if not src_ip and "|" in line:
                    parts = [p.strip() for p in line.split("|")]
                    if len(parts) >= 4:
                        src_ip = parts[0].split()[0] if parts[0].split() else None
                        dst_ip = parts[1].split()[0] if parts[1].split() else None
                        if parts[2]:
                            nums = re.findall(r'\d+', parts[2])
                            if nums:
                                packets = int(nums[0])
                        if parts[3]:
                            nums = re.findall(r'\d+', parts[3])
                            if nums:
                                bytes_count = int(nums[0])
                
                if src_ip and dst_ip:
                    conversations.append({
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "packets": packets,
                        "bytes": bytes_count,
                        "duration_sec": duration,
                        "bps": round(bytes_count * 8 / duration, 2) if duration > 0 else 0
                    })
                    parsed_count += 1
            

            
            # 按流量排序
            conversations.sort(key=lambda x: x['bytes'], reverse=True)
            
            # 补充应用层信息（前5个）
            for conv in conversations[:5]:
                app_info = self._get_conversation_app_layer(pcap_file, conv['src_ip'], conv['dst_ip'])
                conv.update(app_info)
                
        except Exception as e:
            print(f"[!] Warning: Failed to get conversations: {e}")
        
        return conversations[:top_n]
    
    def _get_conversation_app_layer(self, pcap_file: str, src_ip: str, dst_ip: str) -> Dict:
        """获取特定会话的应用层协议信息"""
        result = {
            "protocols": [],
            "ports": [],
            "keywords": []
        }
        
        try:
            # 过滤特定IP对的流量，获取端口信息
            filter_exp = f"ip.addr=={src_ip} and ip.addr=={dst_ip}"
            output = self._run_tshark_command([
                "-r", pcap_file,
                "-Y", filter_exp,
                "-T", "fields",
                "-e", "tcp.srcport",
                "-e", "tcp.dstport", 
                "-e", "udp.srcport",
                "-e", "udp.dstport",
                "-e", "http.request.method",
                "-e", "dns.qry.name",
                "-e", "tls.handshake.type"
            ])
            
            ports = set()
            protocols = set()
            keywords = []
            
            for line in output.strip().splitlines():
                if not line:
                    continue
                parts = line.split('\t')
                
                for i, part in enumerate(parts):
                    if part and part.isdigit():
                        port = int(part)
                        if 0 < port < 65536:
                            ports.add(port)
                            # 识别常见端口
                            if port == 80 or port == 443 or port == 8080:
                                protocols.add("HTTP/HTTPS")
                            elif port == 53:
                                protocols.add("DNS")
                            elif port in [20, 21, 22]:
                                protocols.add("FTP/SSH")
                            elif port == 23:
                                protocols.add("Telnet")
                            elif port == 25 or port == 465 or port == 587:
                                protocols.add("SMTP")
                            elif port == 110 or port == 995:
                                protocols.add("POP3")
                            elif port == 143:
                                protocols.add("IMAP")
                            elif port >= 3306 and port <= 3307:
                                protocols.add("MySQL")
                            elif port == 5432:
                                protocols.add("PostgreSQL")
                            elif port == 6379:
                                protocols.add("Redis")
                            elif port == 27017:
                                protocols.add("MongoDB")
                            elif port >= 5000 and port <= 5010:
                                protocols.add("API/Swarm")
                    elif part in ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS']:
                        protocols.add("HTTP")
                        keywords.append(f"HTTP {part}")
                    elif part and not part.isdigit() and len(part) > 2:
                        if '://' not in part:  # 排除URL
                            keywords.append(part[:50])  # 限制长度
                            
                # 检查是否为TLS
                if '20' in parts:  # TLS Handshake
                    protocols.add("TLS")
            
            result['protocols'] = list(protocols)
            result['ports'] = sorted(list(ports))
            result['keywords'] = list(set(keywords))[:5]  # 限制数量
            
        except Exception as e:
            print(f"[!] Warning: Failed to get app layer info: {e}")
        
        return result
    
    def _parse_duration(self, duration_str: str) -> float:
        """解析持续时间字符串 (如 '30.5s', '1.5m', '2h')"""
        if not duration_str:
            return 0.0
        duration_str = duration_str.strip().lower()
        try:
            if duration_str.endswith('s'):
                return float(duration_str[:-1])
            elif duration_str.endswith('m'):
                return float(duration_str[:-1]) * 60
            elif duration_str.endswith('h'):
                return float(duration_str[:-1]) * 3600
            elif duration_str.endswith('d'):
                return float(duration_str[:-1]) * 86400
            else:
                return float(duration_str)
        except:
            return 0.0
    
    def _detect_anomalies(self, proto_stats: List[Dict], top_convs: List[Dict]) -> List[Dict]:
        """异常检测 - 基于规则的多维度分析
        
        检测维度：
        1. 协议异常 - 非预期协议、协议比例失衡
        2. 流量异常 - 流量突增/突降、异常会话
        3. 端口异常 - 可疑端口、非标准端口
        4. 时序异常 - 会话时间异常
        5. 安全威胁 - 已知攻击模式
        """
        anomalies = []
        

        
        # 1. 获取总流量信息
        total_packets = sum(s['packets'] for s in proto_stats)
        total_bytes = sum(c['bytes'] for c in top_convs)
        total_convs = sum(c['packets'] for c in top_convs)  # 从会话统计包数
        
        # 如果proto_stats为空但top_convs有数据，使用会话统计的包数
        if total_packets == 0 and total_convs > 0:
            total_packets = total_convs

        
        # 只有当协议和会话都没有数据时才报告严重告警
        if total_packets == 0 and not top_convs:
            return [{
                "level": "critical",
                "category": "no_data",
                "title": "无数据包",
                "description": "抓包文件中没有检测到任何数据包",
                "suggestion": "请检查：\n1. 网卡是否选择正确\n2. 网线/链路是否连接正常\n3. 抓包时长是否过短"
            }]
        
        # 如果会话有数据但协议统计为空，说明协议解析可能有问题
        if total_packets > 0 and not proto_stats:
            _log("[WARN] 检测到会话有数据但协议统计为空，可能是 tshark 输出格式异常")

        # 2. 协议异常检测
        proto_dict = {s['protocol']: s for s in proto_stats}
        
        # 2.1 检测异常高比例的某种协议
        suspicious_protocols = {
            'TCP': {'normal_max': 98, 'reason': 'TCP占比过高可能表示扫描或攻击'},
            'UDP': {'normal_max': 95, 'reason': 'UDP占比过高可能是DNS放大攻击'},
            'ICMP': {'normal_max': 10, 'reason': 'ICMP高占比可能是Ping Flood攻击'},
            'ARP': {'normal_max': 20, 'reason': 'ARP流量过多可能是ARP欺骗'},
        }
        
        for proto, config in suspicious_protocols.items():
            if proto in proto_dict:
                percent = proto_dict[proto]['percent']
                if percent > config['normal_max']:
                    anomalies.append({
                        "level": "warning",
                        "category": "protocol_ratio",
                        "title": f"{proto}协议占比异常",
                        "description": f"{proto}协议占总流量的 {percent}%，超过正常范围",
                        "detail": config['reason'],
                        "suggestion": "建议进一步分析该协议的详细会话"
                    })
        
        # 2.2 检测未知/可疑协议
        known_protocols = {
            # 传输层协议
            'TCP', 'UDP', 'ICMP', 'ICMPv6', 'SCTP', 'DCCP',
            # 网络层协议
            'IP', 'IPv4', 'IPv6', 'ip', 'ipv4', 'ipv6', 'ARP', 'RARP', 'OSPF', 'IGMP', 'VRRP',
            # 应用层协议
            'HTTP', 'HTTPS', 'HTTP/XML', 'HTTP/JSON', 'DNS', 'DHCP', 'BOOTP', 'FTP', 'SSH', 
            'TELNET', 'SMTP', 'POP3', 'IMAP', 'SMB', 'SMB2', 'NFS', 'SMB3',
            'SNMP', 'LDAP', 'NTP', 'RIP', 'BGP', 'RTSP', 'RTP', 'RTCP',
            'TLS', 'SSL', 'DTLS', 'SSH', 'FTP', 'TFTP',
            # 即时通讯/流媒体
            'XMPP', 'WebSocket', 'MQTT', 'CoAP', 'WebRTC',
            # 常见服务
            'SSDP', 'mDNS', 'Bonjour', 'UPnP', 'NetBIOS', 'LLMNR',
            # 隧道/VPN
            'PPTP', 'L2TP', 'IPsec', 'GRE', 'VXLAN',
            # 其他
            'VLAN', 'MPLS', 'QinQ', 'STP', 'LLDP', 'CDP', 'IEEE1905',
            'BACnet', 'Modbus', 'PROFINET', 'EtherCAT',
            'websocket', 'http', 'http2', 'http3',
            # 数据链路层
            'Ethernet', 'eth', 'Dot1Q', 'LLC', 'STP',
        }
        
        for stat in proto_stats:
            proto = stat['protocol']
            # 检查是否是已知协议
            is_known = (
                proto in known_protocols or 
                proto.upper() in known_protocols or
                proto.lower() in known_protocols or
                proto.startswith('IPv') or
                proto.startswith('ipv') or
                proto.startswith('HTTP/')
            )
            
            if not is_known:
                if stat['percent'] > 5:  # 未知协议超过5%需要关注
                    anomalies.append({
                        "level": "info",
                        "category": "unknown_protocol",
                        "title": f"检测到未知协议: {proto}",
                        "description": f"协议占比 {stat['percent']}%",
                        "suggestion": "使用Wireshark打开pcap文件手动分析"
                    })
        
        # 3. 端口异常检测
        suspicious_ports = {
            23: ("Telnet", "明文传输，存在安全风险"),
            135: ("Windows RPC", "常用攻击端口"),
            139: ("NetBIOS", "常见攻击面"),
            445: ("SMB", "勒索软件常用端口"),
            1433: ("MSSQL", "数据库端口，避免暴露在公网"),
            3306: ("MySQL", "数据库端口，避免暴露在公网"),
            3389: ("RDP", "远程桌面，暴力破解高发"),
            5432: ("PostgreSQL", "数据库端口"),
            5900: ("VNC", "远程桌面，存在安全风险"),
            6379: ("Redis", "未授权访问高发"),
            8080: ("HTTP Alt", "常用Web服务端口，可能存在漏洞"),
            8443: ("HTTPS Alt", "常用Web服务端口"),
            27017: ("MongoDB", "未授权访问高发"),
        }
        
        for conv in top_convs:
            for port in conv.get('ports', []):
                if port in suspicious_ports:
                    port_name, risk = suspicious_ports[port]
                    anomalies.append({
                        "level": "warning",
                        "category": "suspicious_port",
                        "title": f"会话包含可疑端口 {port} ({port_name})",
                        "description": f"{conv['src_ip']} <-> {conv['dst_ip']}",
                        "detail": risk,
                        "suggestion": f"建议检查该端口的访问日志，确认是否为授权访问"
                    })
        
        # 4. 流量异常检测
        if top_convs:
            avg_bytes = sum(c['bytes'] for c in top_convs) / len(top_convs)
            
            for conv in top_convs:
                # 检测超大流量会话
                if conv['bytes'] > avg_bytes * 10 and conv['bytes'] > 10 * 1024 * 1024:  # >10MB且超过平均值10倍
                    anomalies.append({
                        "level": "warning",
                        "category": "high_traffic",
                        "title": f"高流量会话: {conv['src_ip']} <-> {conv['dst_ip']}",
                        "description": f"流量 {self._format_bytes(conv['bytes'])}，bps {conv['bps']}",
                        "detail": "该会话流量显著高于平均水平",
                        "suggestion": "检查是否为正常业务流量，可能是数据外泄或下载"
                    })
                
                # 检测持续时间很长的会话
                if conv['duration_sec'] > 3600 and conv['bytes'] < 1024 * 1024:  # >1小时但流量很小
                    anomalies.append({
                        "level": "info",
                        "category": "long_connection",
                        "title": f"长连接会话: {conv['src_ip']} <-> {conv['dst_ip']}",
                        "description": f"持续时间 {conv['duration_sec']/3600:.1f}小时，流量较小",
                        "detail": "可能是保持存活的连接或潜在的后门连接",
                        "suggestion": "检查是否为正常的长连接应用（如SSH、数据库连接等）"
                    })
                
                # 检测异常bps（带宽）
                if conv.get('bps', 0) > 100 * 1024 * 1024:  # >100Mbps
                    anomalies.append({
                        "level": "warning",
                        "category": "high_bandwidth",
                        "title": f"高带宽会话: {conv['src_ip']} <-> {conv['dst_ip']}",
                        "description": f"带宽 {conv['bps']/1024/1024:.2f} Mbps",
                        "detail": "该会话占用带宽较高",
                        "suggestion": "确认是否为大数据量传输或异常流量"
                    })
        
        # 5. 安全威胁模式检测（直接检查，不使用 lambda）
        tcp_packets = proto_dict.get('TCP', {}).get('packets', 0)
        tcp_percent = proto_dict.get('TCP', {}).get('percent', 0)
        icmp_percent = proto_dict.get('ICMP', {}).get('percent', 0)
        dns_percent = proto_dict.get('DNS', {}).get('percent', 0)
        udp_percent = proto_dict.get('UDP', {}).get('percent', 0)
        
        # 收集所有端口
        all_ports = set()
        for c in top_convs:
            for p in c.get('ports', []):
                all_ports.add(p)
        
        # TCP SYN Flood: TCP包>10000且占比>90%
        if tcp_packets > 10000 and tcp_percent > 90:
            anomalies.append({
                "level": "critical",
                "category": "security",
                "title": "疑似TCP SYN Flood攻击",
                "description": f"TCP流量 {tcp_packets:,} 包，占比 {tcp_percent:.1f}%",
                "detail": "短时间内大量TCP连接请求，可能是SYN Flood攻击",
                "suggestion": "检查防火墙/IPS日志，阻断异常TCP连接"
            })
        
        # Port Scan: 多个会话包数<=3且端口数>20
        small_packet_convs = [c for c in top_convs if c.get('packets', 0) <= 3]
        if len(small_packet_convs) >= 3 and len(all_ports) > 20:
            anomalies.append({
                "level": "warning",
                "category": "security",
                "title": "疑似端口扫描",
                "description": f"{len(small_packet_convs)}个短会话，涉及{len(all_ports)}个不同端口",
                "detail": "检测到多个端口的小流量会话，可能是端口扫描行为",
                "suggestion": "检查防火墙日志，关注异常的端口访问"
            })
        
        # ICMP Flood: ICMP占比>20%
        if icmp_percent > 20:
            anomalies.append({
                "level": "warning",
                "category": "security",
                "title": "疑似ICMP Flood攻击",
                "description": f"ICMP流量占比 {icmp_percent:.1f}%",
                "detail": "ICMP流量异常偏高，可能是Ping Flood攻击",
                "suggestion": "考虑限制ICMP流量或检查网络设备"
            })
        
        # DNS Amplification: DNS占比>30%且UDP占比>80%
        if dns_percent > 30 and udp_percent > 80:
            anomalies.append({
                "level": "critical",
                "category": "security",
                "title": "疑似DNS放大攻击",
                "description": f"DNS占比{dns_percent:.1f}%，UDP总占比{udp_percent:.1f}%",
                "detail": "检测到大量DNS流量，可能是DNS放大攻击",
                "suggestion": "检查DNS服务器日志，确认是否为攻击受害者"
            })
        
        # 5.1 DNS异常检测 - DNS错误响应
        dns_errors = proto_dict.get('DNS', {}).get('percent', 0)
        if dns_errors > 5:
            anomalies.append({
                "level": "warning",
                "category": "security",
                "title": "DNS错误响应偏高",
                "description": f"DNS流量占总流量 {dns_errors:.1f}%，正常应低于5%",
                "detail": "可能存在恶意软件连接被封锁的域名，或DGA（域名生成算法）活动",
                "suggestion": "检查是否有设备连接异常域名，可能是僵尸网络信标"
            })
        
        # 5.2 检测内部网络重传（网络质量问题）
        internal_convs = [c for c in top_convs if c['src_ip'].startswith('192.168.') or c['src_ip'].startswith('10.') or c['src_ip'].startswith('172.')]
        if internal_convs and len(internal_convs) > 3:
            # 内部网络中多个短会话可能表示重传或网络拥塞
            low_throughput = [c for c in internal_convs if c.get('bps', 0) < 1000 and c.get('packets', 0) > 5]
            if len(low_throughput) > 2:
                anomalies.append({
                    "level": "info",
                    "category": "network_health",
                    "title": "内部网络可能存在质量问题",
                    "description": f"{len(low_throughput)}个内部会话速率异常低",
                    "detail": "低速率多会话可能表示网络拥塞、延迟过高或存在丢包",
                    "suggestion": "检查交换机/路由器状态，测试网络延迟和丢包率"
                })
        
        # 5.3 检测可能的ARP欺骗
        arp_count = proto_dict.get('ARP', {}).get('packets', 0)
        arp_percent = proto_dict.get('ARP', {}).get('percent', 0)
        if arp_percent > 15:
            anomalies.append({
                "level": "warning",
                "category": "security",
                "title": "ARP流量异常偏高",
                "description": f"ARP流量占 {arp_percent:.1f}%",
                "detail": "ARP流量过多可能是ARP欺骗攻击的迹象，也可能是网络拓扑发现",
                "suggestion": "使用 'arp -a' 检查ARP表是否有异常绑定"
            })
        
        # 5.4 检测非常用端口上的高流量
        unusual_high_traffic = []
        for conv in top_convs:
            ports = conv.get('ports', [])
            high_risk_ports = [23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379]
            if any(p in high_risk_ports for p in ports) and conv.get('bytes', 0) > 1024 * 1024:
                unusual_high_traffic.append(conv)
        
        if unusual_high_traffic:
            for conv in unusual_high_traffic[:2]:  # 最多报告2个
                ports = conv.get('ports', [])
                risky = [p for p in ports if p in [23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379]]
                anomalies.append({
                    "level": "warning",
                    "category": "security",
                    "title": f"高危端口存在大流量传输",
                    "description": f"{conv['src_ip']} -> {conv['dst_ip']}, 流量 {self._format_bytes(conv.get('bytes', 0))}",
                    "detail": f"端口 {risky} 为高危端口，存在较大流量传输",
                    "suggestion": "确认是否为授权访问，高危端口不应暴露在公网"
                })
        
        # 5.5 检测可能的SSH/Telnet暴力破解
        telnet_convs = [c for c in top_convs if 23 in c.get('ports', [])]
        if telnet_convs:
            for conv in telnet_convs[:1]:
                anomalies.append({
                    "level": "warning",
                    "category": "security",
                    "title": "检测到Telnet流量",
                    "description": f"{conv['src_ip']} -> {conv['dst_ip']}",
                    "detail": "Telnet是明文传输协议，存在安全风险，建议使用SSH替代",
                    "suggestion": "如非必要，建议关闭Telnet服务，使用SSH进行远程访问"
                })
        
        # 5.6 检测可能的Web攻击（HTTP明文传输）
        http_convs = [c for c in top_convs if 80 in c.get('ports', []) or 8080 in c.get('ports', [])]
        https_convs = [c for c in top_convs if 443 in c.get('ports', [])]
        if http_convs and not https_convs:
            anomalies.append({
                "level": "info",
                "category": "security",
                "title": "存在HTTP明文流量",
                "description": f"检测到 {len(http_convs)} 个HTTP会话，无HTTPS流量",
                "detail": "HTTP为明文传输，数据容易被窃取",
                "suggestion": "建议将Web服务迁移到HTTPS，使用TLS加密传输"
            })
        
        # 5.7 检测可能的数据库端口暴露
        db_convs = [c for c in top_convs if any(p in [3306, 5432, 1433, 1521, 27017] for p in c.get('ports', []))]
        if db_convs:
            external_db = [c for c in db_convs if not (c['dst_ip'].startswith('192.168.') or c['dst_ip'].startswith('10.') or c['dst_ip'].startswith('127.'))]
            if external_db:
                for conv in external_db[:1]:
                    anomalies.append({
                        "level": "critical",
                        "category": "security",
                        "title": "数据库端口暴露到外网",
                        "description": f"{conv['src_ip']} -> {conv['dst_ip']}",
                        "detail": "数据库端口检测到外部访问，存在严重安全风险",
                        "suggestion": "立即检查数据库访问日志，限制数据库端口仅允许内网访问"
                    })
        
        # 6. 返回结果，按严重级别排序（简化排序逻辑避免 index 问题）
        level_order = {"critical": 0, "warning": 1, "info": 2}
        anomalies.sort(key=lambda x: level_order.get(x.get('level', ''), 3))
        
        return anomalies
    
    def _format_bytes(self, bytes_count: int) -> str:
        """格式化字节数为人类可读格式"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_count < 1024:
                return f"{bytes_count:.2f} {unit}"
            bytes_count /= 1024
        return f"{bytes_count:.2f} PB"
    
    def capture_and_analyze(
        self,
        interface: str,
        duration: int = 10,
        filter_str: Optional[str] = None
    ) -> Dict:
        """Capture packets and analyze statistics"""
        print(f"[*] Starting capture, duration {duration} seconds...")
        print(f"[*] Interface: {interface}")
        if filter_str:
            print(f"[*] Filter: {filter_str}")
        
        # temp file to save capture
        temp_file = "capture_{}.pcap".format(datetime.now().strftime('%Y%m%d_%H%M%S'))
        
        # build capture command
        capture_cmd = [
            self.tshark_path,
            "-i", interface,
            "-a", "duration:{}".format(duration),
            "-w", temp_file
        ]
        if filter_str:
            capture_cmd.extend(["-f", filter_str])
        
        result = subprocess.run(capture_cmd, capture_output=True)
        stderr = fix_encoding(result.stderr.decode())
        if result.returncode != 0:
            raise Exception(f"Capture failed: {stderr}")
        
        print("[OK] Capture completed, starting analysis...")
        
        # Check file size first
        file_size = os.path.getsize(temp_file)
        print(f"[*] Capture file size: {file_size} bytes")
        
        if file_size < 500:
            print(f"[!] Warning: Capture file is very small ({file_size} bytes)")
        
        # extract protocol distribution statistics
        proto_stats = self._get_protocol_stats(temp_file)
        print(f"[*] Protocol statistics done, {len(proto_stats)} protocols detected")
        
        # extract top IP conversations
        top_convs = self._get_top_conversations(temp_file, top_n=10)
        print(f"[*] Top conversations extracted, {len(top_convs)} conversations found")
        
        # run anomaly detection
        anomalies = self._detect_anomalies(proto_stats, top_convs)
        print(f"[*] Anomaly detection completed, {len(anomalies)} anomalies found")
        
        return {
            "timestamp": datetime.now().isoformat(),
            "interface": interface,
            "duration": duration,
            "filter": filter_str,
            "file_size": file_size,
            "temp_file": temp_file,
            "protocol_stats": proto_stats,
            "top_conversations": top_convs,
            "anomalies": anomalies,
            "summary": {
                # 如果 proto_stats 为空，使用 top_convs 计算后备
                "total_packets": sum(s['packets'] for s in proto_stats) if proto_stats else sum(c['packets'] for c in top_convs),
                "total_protocols": len(proto_stats) if proto_stats else (len(set(p for c in top_convs for p in c.get('protocols', []))) if top_convs else 0),
                "total_conversations": len(top_convs),
                "total_anomalies": len(anomalies),
                "critical_count": sum(1 for a in anomalies if a.get('level') == 'critical'),
                "warning_count": sum(1 for a in anomalies if a.get('level') == 'warning'),
                "info_count": sum(1 for a in anomalies if a.get('level') == 'info'),
            }
        }


def call_ai_analysis(prompt: str, api_endpoint: str = ARK_API_ENDPOINT, 
                      api_key: str = ARK_API_KEY, model: str = ARK_MODEL) -> str:
    """Call AI analysis API"""
    request_body = {
        "model": model,
        "messages": [
            {"role": "system", "content": """你是一个专业的网络工程师，负责分析网络抓包数据。
请基于提供的抓包统计数据，给出专业的网络分析报告，包括：
1. 网络流量概况总结
2. 异常流量分析
3. 网络安全建议
4. 优化建议

请使用中文回复，使用清晰的Markdown格式。"""},
            {"role": "user", "content": prompt}
        ],
        "temperature": 0.7,
        "max_tokens": 4000
    }
    
    json_data = json.dumps(request_body).encode('utf-8')
    
    try:
        req = urllib.request.Request(api_endpoint)
        req.add_header('Content-Type', 'application/json')
        req.add_header('Authorization', 'Bearer {}'.format(api_key))
        
        with urllib.request.urlopen(req, data=json_data, timeout=120) as response:
            response_data = response.read().decode('utf-8')
            result = json.loads(response_data)
            
            # parse response
            if "choices" in result and len(result["choices"]) > 0:
                ai_response = result["choices"][0]["message"]["content"]
                return fix_encoding(ai_response)
            else:
                raise Exception("Unexpected API response: {}".format(response_data))
    except urllib.error.HTTPError as e:
        error_body = e.read().decode('utf-8')
        raise Exception("API call failed: {} {} - {}".format(e.code, e.reason, error_body))
    except Exception as e:
        raise Exception("AI call failed: network error - {}".format(str(e)))


def format_ai_prompt_with_scenario(result: Dict, scenario: str = "") -> str:
    """Format prompt for AI analysis with scenario context"""
    
    # 构建协议统计摘要
    proto_summary = []
    for stat in result.get('protocol_stats', [])[:10]:
        proto_summary.append(f"- {stat['protocol']}: {stat['packets']} 包 ({stat['percent']}%)")
    
    # 构建会话摘要
    conv_summary = []
    for conv in result.get('top_conversations', [])[:5]:
        conv_info = f"- {conv['src_ip']} <-> {conv['dst_ip']}: {conv['packets']} 包, {conv['bytes']} bytes"
        if conv.get('ports'):
            conv_info += f", 端口: {conv['ports']}"
        if conv.get('protocols'):
            conv_info += f", 协议: {conv['protocols']}"
        conv_summary.append(conv_info)
    
    # 构建异常摘要
    anomalies_summary = []
    for anomaly in result.get('anomalies', [])[:5]:
        anomalies_summary.append(f"- [{anomaly['level'].upper()}] {anomaly['title']}: {anomaly['description']}")
    
    prompt = f"""## 抓包场景
{scenario}

## 基本信息
- 抓包时间: {result['timestamp']}
- 网卡: {result['interface']}
- 抓包时长: {result['duration']}秒
- 文件大小: {result.get('file_size', 0)} bytes

## 流量统计摘要
**总包数**: {result.get('summary', {}).get('total_packets', 0)}
**协议数**: {result.get('summary', {}).get('total_protocols', 0)}
**会话数**: {result.get('summary', {}).get('total_conversations', 0)}

### 协议分布 (TOP 10)
{chr(10).join(proto_summary)}

### 流量TOP会话 (TOP 5)
{chr(10).join(conv_summary)}

### 异常检测结果
**总数**: {result.get('summary', {}).get('total_anomalies', 0)}
- 严重: {result.get('summary', {}).get('critical_count', 0)}
- 警告: {result.get('summary', {}).get('warning_count', 0)}
- 信息: {result.get('summary', {}).get('info_count', 0)}

{chr(10).join(anomalies_summary)}

请分析以上数据，给出专业的网络分析报告。"""

    return prompt


def generate_structured_report(result: Dict) -> str:
    """生成结构化的文本报告（不依赖AI）"""
    
    report = []
    report.append("=" * 60)
    report.append("网络抓包分析报告")
    report.append("=" * 60)
    report.append("")
    
    # 1. 基本信息
    report.append("【1. 基本信息】")
    report.append(f"  抓包时间: {result['timestamp']}")
    report.append(f"  网卡: {result['interface']}")
    report.append(f"  抓包时长: {result['duration']}秒")
    report.append(f"  文件大小: {result.get('file_size', 0)} bytes")
    report.append("")
    
    # 2. 统计摘要
    summary = result.get('summary', {})
    report.append("【2. 统计摘要】")
    report.append(f"  总数据包: {summary.get('total_packets', 0):,}")
    report.append(f"  检测协议: {summary.get('total_protocols', 0)} 种")
    report.append(f"  IP会话: {summary.get('total_conversations', 0)} 对")
    report.append("")
    
    # 3. 协议分布
    report.append("【3. 协议分布】")
    proto_stats = result.get('protocol_stats', [])
    if proto_stats:
        # 找出最流行的协议
        top_protocols = sorted(proto_stats, key=lambda x: x['packets'], reverse=True)[:10]
        for i, stat in enumerate(top_protocols, 1):
            bar = "█" * int(stat['percent'] / 2) + "░" * (50 - int(stat['percent'] / 2))
            report.append(f"  {i:2d}. {stat['protocol']:<15} {stat['packets']:>8,} 包 {bar} {stat['percent']:5.1f}%")
    else:
        report.append("  暂无数据")
    report.append("")
    
    # 4. 流量TOP会话
    report.append("【4. 流量TOP会话】")
    top_convs = result.get('top_conversations', [])
    if top_convs:
        for i, conv in enumerate(top_convs, 1):
            report.append(f"  {i:2d}. {conv['src_ip']:<15} <-> {conv['dst_ip']:<15}")
            report.append(f"      包数: {conv['packets']:>6,} | 流量: {_format_bytes(conv['bytes']):>10} | 带宽: {_format_bps(conv.get('bps', 0))}")
            if conv.get('ports'):
                report.append(f"      端口: {conv['ports']}")
            if conv.get('protocols'):
                report.append(f"      协议: {', '.join(conv['protocols'])}")
    else:
        report.append("  暂无数据")
    report.append("")
    
    # 5. 异常检测
    anomalies = result.get('anomalies', [])
    report.append("【5. 异常检测】")
    if anomalies:
        level_icons = {"critical": "🔴", "warning": "🟠", "info": "🔵"}
        level_names = {"critical": "严重", "warning": "警告", "info": "提示"}
        
        for anomaly in anomalies:
            icon = level_icons.get(anomaly['level'], "⚪")
            name = level_names.get(anomaly['level'], "未知")
            report.append(f"  {icon} [{name}] {anomaly['title']}")
            report.append(f"      {anomaly.get('description', '')}")
            if anomaly.get('detail'):
                report.append(f"      详情: {anomaly['detail']}")
            if anomaly.get('suggestion'):
                report.append(f"      建议: {anomaly['suggestion'].replace(chr(10), ' | ')}")
            report.append("")
    else:
        report.append("  ✅ 未检测到明显异常")
        report.append("")
    
    report.append("=" * 60)
    report.append("报告生成时间: {}".format(datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
    report.append("=" * 60)
    
    return "\n".join(report)


def _format_bytes(bytes_count: int) -> str:
    """格式化字节数"""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if bytes_count < 1024:
            return f"{bytes_count:.1f} {unit}"
        bytes_count /= 1024
    return f"{bytes_count:.1f} TB"


def _format_bps(bps: float) -> str:
    """格式化比特率"""
    if bps < 1000:
        return f"{bps:.0f} bps"
    elif bps < 1000 * 1000:
        return f"{bps/1000:.1f} Kbps"
    elif bps < 1000 * 1000 * 1000:
        return f"{bps/1000/1000:.1f} Mbps"
    else:
        return f"{bps/1000/1000/1000:.2f} Gbps"


def main():
    parser = argparse.ArgumentParser(description='Network AI Analyzer - Automatic packet capture analysis with AI')
    parser.add_argument('-i', '--interface', help='Interface name/number to capture')
    parser.add_argument('-d', '--duration', type=int, default=10, help='Capture duration in seconds (default: 10)')
    parser.add_argument('-f', '--filter', help='Capture filter (optional, example: "vlan 100")')
    parser.add_argument('--list', action='store_true', help='List all interfaces')
    parser.add_argument('--scenario', default='核心交换汇聚口', help='Capture scenario description')
    parser.add_argument('--local-only', action='store_true', help='Only generate local report without AI')
    parser.add_argument('--output', help='Output file path (default: analysis_YYYYMMDD_HHMMSS.txt)')
    args = parser.parse_args()
    
    analyzer = TsharkAnalyzer()
    
    if args.list:
        print("\n[*] Available interfaces:")
        interfaces = analyzer.list_interfaces()
        for i, iface in enumerate(interfaces):
            print("  {}. {} -> {}".format(i+1, iface['display_name'], iface['device_path']))
        print("\n[!] Hint: You can use number to select interface, e.g. '-i 1'")
        return
    
    if not args.interface:
        print("[X] Please specify an interface to capture (use --list to see available)")
        sys.exit(1)
    
    # if input is digit, use it as index to get interface
    interfaces = analyzer.list_interfaces()
    if args.interface.isdigit() and 1 <= int(args.interface) <= len(interfaces):
        interface = interfaces[int(args.interface)-1]["device_path"]
    else:
        interface = args.interface
    
    result = analyzer.capture_and_analyze(interface, args.duration, args.filter)
    
    # 生成结构化报告
    print("\n[*] Generating structured report...")
    report = generate_structured_report(result)
    print(report)
    
    # 保存报告
    output_file = args.output or "analysis_{}.txt".format(datetime.now().strftime('%Y%m%d_%H%M%S'))
    with open(output_file, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"\n[*] Report saved to {output_file}")
    
    # 保存JSON数据
    json_file = output_file.replace('.txt', '.json')
    with open(json_file, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"[*] JSON data saved to {json_file}")
    
    # 调用AI分析（可选）
    if not args.local_only:
        print("\n[*] Calling AI analysis...")
        prompt = format_ai_prompt_with_scenario(result, args.scenario)
        try:
            ai_result = call_ai_analysis(prompt)
            print("\n[*] AI Analysis Result:\n")
            print(ai_result)
            
            # 保存AI结果
            ai_file = output_file.replace('.txt', '_ai.md')
            with open(ai_file, "w", encoding="utf-8") as f:
                f.write(ai_result)
            print(f"\n[*] AI report saved to {ai_file}")
        except Exception as e:
            print(f"[!] AI analysis failed: {e}")
            print("[*] You can use --local-only to skip AI analysis")


if __name__ == "__main__":
    main()
