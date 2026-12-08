"""
AEGIS-NIDS System Windows & Network Port Inspector Module.
Provides real-time inspection of:
1. All open application windows and desktop applications (e.g. Chrome, WhatsApp, Teams, OneDrive, Ollama, Terminal, Python).
2. All active network sockets and ports (Wi-Fi, Ethernet, Loopback, listening ports, established connections).
3. Mapping of network traffic and ports directly to specific system windows, processes, and application families.
4. Auto-detection and resolution of active Wi-Fi adapters for live packet capture.
"""
import os
import time
import socket
import ctypes
from ctypes import wintypes
import psutil
from typing import List, Dict, Any, Tuple, Optional, Set

# Comprehensive application mapping
KNOWN_APPS: Dict[str, str] = {
    'chrome.exe': 'Google Chrome',
    'msedge.exe': 'Microsoft Edge',
    'msedgewebview2.exe': 'Edge WebView2',
    'firefox.exe': 'Mozilla Firefox',
    'winword.exe': 'Microsoft Word',
    'excel.exe': 'Microsoft Excel',
    'powerpnt.exe': 'Microsoft PowerPoint',
    'notepad.exe': 'Notepad',
    'whatsapp.root.exe': 'WhatsApp',
    'whatsapp.exe': 'WhatsApp',
    'ms-teams.exe': 'Microsoft Teams',
    'msteams.exe': 'Microsoft Teams',
    'windowsterminal.exe': 'Windows Terminal',
    'powershell.exe': 'PowerShell',
    'pwsh.exe': 'PowerShell Core',
    'cmd.exe': 'Command Prompt',
    'code.exe': 'Visual Studio Code',
    'cursor.exe': 'Cursor IDE',
    'onedrive.exe': 'Microsoft OneDrive',
    'onedrive.sync.service.exe': 'Microsoft OneDrive',
    'ollama.exe': 'Ollama AI',
    'ollama app.exe': 'Ollama AI',
    'python.exe': 'Python / AEGIS-NIDS',
    'pythonw.exe': 'Python GUI',
    'oracle.exe': 'Oracle Database',
    'tnslsnr.exe': 'Oracle Database Listener',
    'vmware-authd.exe': 'VMware Workstation',
    'vmware-tray.exe': 'VMware Workstation',
    'vmware.exe': 'VMware Workstation',
    'lms.exe': 'Intel Management Engine',
    'agy.exe': 'Antigravity CLI',
    'explorer.exe': 'File Explorer',
    'discord.exe': 'Discord',
    'slack.exe': 'Slack',
    'spotify.exe': 'Spotify',
    'systemsettings.exe': 'Windows Settings',
    'applicationframehost.exe': 'Windows Application',
    'm365copilot.exe': 'Microsoft 365 Copilot',
    'svchost.exe': 'Windows Services (svchost)',
    'system': 'Windows Kernel / System'
}

# Windows internal / driver / invisible handles to ignore
INTERNAL_GHOST_TITLES: Set[str] = {
    'n/a', '', 'olemainthreadwndname', 'default ime', 'msctfime ui', 
    'program manager', 'dwm notification window', 'nvsvc', 'nvidia wmi provider',
    'task host window', 'quick settings', 'crossdeviceresumewindow', 'start',
    'windows widgets', 'olechannelwnd', 'new notification', 'windows input experience',
    'desktopwindowxamlsource', 'dde server window', 'change notify', 'changenotify',
    'battery meter', 'shell handwriting canvas', 'bluetoothnotificationareaiconwindowclass',
    'miracastconnectionwindow', 'cconnectionprovider_wnd', 'autosubtypeonaudiosession',
    'wavesfxconnection_capture', 'wavesfxconnection_render', 'ms_webcheckmonitor',
    'uxdservice', 'system resource monitor', 'explorer', 'securityhealthsystray',
    'adobecollabsynchronizernotification', 'realtekaudiobackgroundprocessclass',
    'realtekaudioadminbackgroundprocessclass', 'windows push notifications platform',
    'rtc video pnp listener'
}

# In-memory cache for high-speed UI responsiveness
_CACHE = {
    "windows": [],
    "windows_ts": 0,
    "ports": [],
    "ports_ts": 0
}

def _build_process_map() -> Tuple[Dict[int, str], Dict[str, List[int]]]:
    """
    Builds an ultra-fast map of PID -> process name, and lower(name) -> list of PIDs.
    Only queries pid and name so it completes in under 25ms instead of multiple seconds.
    """
    proc_map: Dict[int, str] = {}
    name_to_pids: Dict[str, List[int]] = {}
    for p in psutil.process_iter(['pid', 'name']):
        try:
            pid = p.info['pid']
            name = p.info['name'] or ''
            proc_map[pid] = name
            name_l = name.lower()
            if name_l not in name_to_pids:
                name_to_pids[name_l] = []
            name_to_pids[name_l].append(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return proc_map, name_to_pids

def _resolve_app_family(pid: int, proc_map: Dict[int, str], name_to_pids: Dict[str, List[int]]) -> Tuple[str, str, List[int]]:
    """
    Resolves the friendly application name, canonical process name, and all related PIDs
    (e.g., child webviews of WhatsApp, helper processes of Chrome/Teams/OneDrive) with O(1) lookups.
    """
    if pid <= 0:
        return ('Windows Kernel / System', 'System', [pid])
        
    pname = proc_map.get(pid)
    if not pname:
        try:
            pname = psutil.Process(pid).name()
            proc_map[pid] = pname
        except Exception:
            return (f'PID {pid}', f'PID {pid}', [pid])
        
    pname_l = pname.lower()
    
    # Check parent relationship for webview2 / worker processes
    if 'webview' in pname_l:
        try:
            ppid = psutil.Process(pid).ppid()
            p_pname = proc_map.get(ppid, '').lower()
            if 'whatsapp' in p_pname:
                pname = 'WhatsApp.Root.exe'
                pname_l = 'whatsapp.root.exe'
            elif 'teams' in p_pname:
                pname = 'ms-teams.exe'
                pname_l = 'ms-teams.exe'
            elif 'edge' in p_pname:
                pname = 'msedge.exe'
                pname_l = 'msedge.exe'
        except Exception:
            pass

    family_pids = set(name_to_pids.get(pname_l, [pid]))
    if 'onedrive' in pname_l:
        family_pids.update(name_to_pids.get('onedrive.sync.service.exe', []))
    elif 'vmware' in pname_l:
        family_pids.update(name_to_pids.get('vmware-authd.exe', []))
        family_pids.update(name_to_pids.get('vmware-tray.exe', []))
            
    app_label = KNOWN_APPS.get(pname_l, pname)
    return (app_label, pname, sorted(list(family_pids)))

def get_open_system_windows(force_refresh: bool = False) -> List[Dict[str, Any]]:
    """
    Enumerates open application windows and desktop applications in the user session.
    Accurately maps sockets across child processes (e.g. WhatsApp, Teams, Chrome).
    Returns list of dicts with: pid, pids, process, app_name, window_title, memory_mb, status, socket_count, is_visible.
    """
    now = time.time()
    if not force_refresh and (now - _CACHE["windows_ts"]) < 2.0 and _CACHE["windows"]:
        return _CACHE["windows"]

    user32 = ctypes.windll.user32
    hdesk = user32.OpenInputDesktop(0, False, 0x01FF)
    if hdesk:
        user32.SetThreadDesktop(hdesk)

    raw_windows = []

    def enum_cb(hwnd, lParam):
        length = user32.GetWindowTextLengthW(hwnd)
        if length > 0:
            buff = ctypes.create_unicode_buffer(length + 1)
            user32.GetWindowTextW(hwnd, buff, length + 1)
            title = buff.value.strip()
            t_low = title.lower()
            if (t_low not in INTERNAL_GHOST_TITLES and 
                not t_low.startswith('realtek jack windows') and
                not t_low.startswith('gdi+ window') and
                not t_low.startswith('.net-broadcasteventwindow') and
                not t_low.startswith('h.notifyicon') and
                not t_low.startswith('nvcontainerwindowclass')):
                vis = bool(user32.IsWindowVisible(hwnd))
                pid = ctypes.c_ulong()
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                raw_windows.append((pid.value, title, vis))
        return True

    WNDENUM = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows(WNDENUM(enum_cb), 0)
    
    if hdesk:
        user32.CloseDesktop(hdesk)

    proc_map, name_to_pids = _build_process_map()

    # Pre-calculate active sockets by PID
    conns = []
    try:
        conns = psutil.net_connections(kind='inet')
    except Exception:
        pass
        
    pid_socket_counts = {}
    for c in conns:
        if c.pid:
            pid_socket_counts[c.pid] = pid_socket_counts.get(c.pid, 0) + 1

    # Group windows by Application Family
    apps_grouped: Dict[str, Dict[str, Any]] = {}
    for pid, title, vis in raw_windows:
        app_label, proc_name, family_pids = _resolve_app_family(pid, proc_map, name_to_pids)
        if app_label not in apps_grouped:
            apps_grouped[app_label] = {
                'pid': pid,
                'pids': family_pids,
                'process': proc_name,
                'app_name': app_label,
                'window_title': title,
                'is_visible': vis
            }
        else:
            # If current candidate is visible and existing was not, upgrade window title & visibility
            if vis and not apps_grouped[app_label]['is_visible']:
                apps_grouped[app_label]['window_title'] = title
                apps_grouped[app_label]['is_visible'] = True
                apps_grouped[app_label]['pid'] = pid
            elif not apps_grouped[app_label]['window_title'] and title:
                apps_grouped[app_label]['window_title'] = title
            # Merge PIDs
            apps_grouped[app_label]['pids'] = sorted(list(set(apps_grouped[app_label]['pids'] + family_pids)))

    # Ensure key socket-bearing engines are included if running
    special_services = [
        ('python.exe', 'Python / AEGIS-NIDS', 'AEGIS-NIDS Server Engine (API & UI)'),
        ('oracle.exe', 'Oracle Database', 'Oracle DB Engine & Listener'),
        ('ollama.exe', 'Ollama AI', 'Ollama Local LLM Service')
    ]
    for proc_key, app_label, default_title in special_services:
        pids = name_to_pids.get(proc_key, [])
        if pids and app_label not in apps_grouped:
            apps_grouped[app_label] = {
                'pid': pids[0],
                'pids': pids,
                'process': proc_key,
                'app_name': app_label,
                'window_title': default_title,
                'is_visible': False
            }

    # Also dynamically include any running application with active network sockets
    # (e.g. Chrome tabs, Edge, Firefox, IDEs, desktop clients)
    for p_id, count in pid_socket_counts.items():
        if count > 0:
            app_label, proc_name, fam_pids = _resolve_app_family(p_id, proc_map, name_to_pids)
            if app_label not in apps_grouped:
                apps_grouped[app_label] = {
                    'pid': p_id,
                    'pids': fam_pids,
                    'process': proc_name,
                    'app_name': app_label,
                    'window_title': f"{app_label} (Active Network Sockets)",
                    'is_visible': False
                }

    # Build final list
    windows = []
    for app_label, data in apps_grouped.items():
        all_pids = data['pids']
        sock_count = sum(pid_socket_counts.get(p, 0) for p in all_pids)
        
        # Calculate total memory across process family efficiently
        total_rss = 0
        for p in all_pids[:6]:  # sample primary / worker processes
            try:
                total_rss += psutil.Process(p).memory_info().rss
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        mem_mb = round(total_rss / (1024 * 1024), 1)

        is_vis = data['is_visible']
        if is_vis:
            status = 'Active'
        elif sock_count > 0 and 'Engine' in data['window_title']:
            status = 'Running Engine'
        else:
            status = 'Minimized / Tray'

        windows.append({
            "pid": data['pid'],
            "pids": all_pids,
            "process": data['process'],
            "app_name": data['app_name'],
            "window_title": data['window_title'],
            "memory_mb": mem_mb,
            "status": status,
            "socket_count": sock_count,
            "is_visible": is_vis
        })

    # Sort priority: Active visible windows first, then by socket count descending, then alphabetically
    def sort_order(w):
        vis_pri = 0 if w['is_visible'] else 1
        sock_pri = -w['socket_count']
        return (vis_pri, sock_pri, w['app_name'].lower())

    windows.sort(key=sort_order)
    _CACHE["windows"] = windows
    _CACHE["windows_ts"] = now
    return windows

def get_active_system_ports(limit: int = 500, force_refresh: bool = False, windows: Optional[List[Dict[str, Any]]] = None, working_only: bool = False) -> List[Dict[str, Any]]:
    """
    Inspects all opened network ports and active sockets (Wi-Fi, Ethernet, Localhost, etc.).
    Maps every connection directly to its application family and window description.
    Returns: Protocol, Local Address, Remote Address, Status, PID, Process Name, App Name, Window Title, is_working, socket_id.
    """
    now = time.time()
    if not force_refresh and not working_only and (now - _CACHE["ports_ts"]) < 0.6 and _CACHE["ports"]:
        return _CACHE["ports"]

    if windows is None:
        windows = get_open_system_windows(force_refresh=force_refresh)
    proc_map, name_to_pids = _build_process_map()
    
    # Map PID to Window and App Name
    pid_to_window = {}
    pid_to_app = {}
    pid_to_proc = {}
    
    for w in windows:
        for p in w.get('pids', [w['pid']]):
            pid_to_window[p] = w['window_title']
            pid_to_app[p] = w.get('app_name', w['process'])
            pid_to_proc[p] = w['process']

    results = []
    try:
        conns = psutil.net_connections(kind='inet')
        for c in conns:
            l_ip = c.laddr.ip if c.laddr else ""
            l_port = c.laddr.port if c.laddr else 0
            
            r_ip = c.raddr.ip if c.raddr else ""
            r_port = c.raddr.port if c.raddr else ""
            
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            status = c.status if c.status else ("LISTEN" if (l_port and not r_ip) else "OPEN")
            pid = c.pid or 0

            # Dynamic classification: Check if socket is currently active & working
            # Closed/lingering sockets (TIME_WAIT, CLOSE_WAIT, FIN_WAIT, etc.) are marked not working
            is_working = (
                status in ('ESTABLISHED', 'LISTEN', 'SYN_SENT', 'SYN_RECV') or 
                (proto == 'UDP' and status in ('OPEN', 'ESTABLISHED', 'LISTEN'))
            )

            if working_only and not is_working:
                continue
            
            # Resolve process and app name
            app_name = pid_to_app.get(pid, "")
            pname = pid_to_proc.get(pid, "")
            wtitle = pid_to_window.get(pid, "")
            
            if not pname and pid > 0:
                pname = proc_map.get(pid, "")
                if not pname:
                    try:
                        pname = psutil.Process(pid).name()
                        proc_map[pid] = pname
                    except Exception:
                        pname = "System"
            elif pid == 0:
                pname = "System / Kernel"
                app_name = "Windows Kernel / System"

            if not app_name:
                resolved_app, _, _ = _resolve_app_family(pid, proc_map, name_to_pids)
                app_name = resolved_app

            if not wtitle:
                wtitle = app_name if app_name else "-"
            
            # Format clean IP:Port displays handling IPv6 brackets
            if ":" in l_ip and not l_ip.startswith("["):
                local_display = f"[{l_ip}]:{l_port}" if l_port else l_ip
            else:
                local_display = f"{l_ip}:{l_port}" if l_port else l_ip

            if r_ip:
                if ":" in r_ip and not r_ip.startswith("["):
                    remote_display = f"[{r_ip}]:{r_port}" if r_port else r_ip
                else:
                    remote_display = f"{r_ip}:{r_port}" if r_port else str(r_ip)
            else:
                remote_display = "-"
            
            # Scope categorization
            if l_ip in ("127.0.0.1", "::1"):
                scope = "Localhost"
            elif l_ip.startswith("192.168.") or l_ip.startswith("10.") or l_ip.startswith("172."):
                scope = "Wi-Fi / LAN (IPv4)"
            elif l_ip.startswith("2405:") or l_ip.startswith("fe80:"):
                scope = "Wi-Fi (IPv6)"
            elif l_ip in ("0.0.0.0", "::"):
                scope = "Listening (All Interfaces)"
            else:
                scope = "External"

            socket_id = f"{proto}_{local_display}->{remote_display}_{pid}"

            results.append({
                "socket_id": socket_id,
                "pid": pid,
                "process": pname,
                "app_name": app_name,
                "window": wtitle,
                "protocol": proto,
                "local_address": local_display,
                "local_ip": l_ip,
                "local_port": l_port,
                "remote_address": remote_display,
                "remote_ip": r_ip,
                "remote_port": r_port,
                "status": status,
                "network_scope": scope,
                "is_working": is_working
            })
    except Exception:
        pass

    # Clean, intuitive sorting: ESTABLISHED first, then LISTEN, then user applications
    status_priority = {'ESTABLISHED': 0, 'SYN_SENT': 1, 'LISTEN': 2, 'TIME_WAIT': 3, 'CLOSE_WAIT': 4}
    results.sort(key=lambda x: (
        status_priority.get(x['status'], 5), 
        0 if x['app_name'] not in ('Windows Services (svchost)', 'Windows Kernel / System') else 1,
        x['app_name'].lower(),
        x['process'].lower()
    ))
    res = results[:limit]
    if not working_only:
        _CACHE["ports"] = res
        _CACHE["ports_ts"] = now
    return res

def get_network_interfaces_info() -> Dict[str, Any]:
    """
    Returns all detected network interfaces with a special focus on the active Wi-Fi connection.
    """
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    
    interfaces = []
    active_wifi = None
    
    for name, addr_list in addrs.items():
        ipv4 = []
        ipv6 = []
        mac = ""
        for a in addr_list:
            if a.family == 2:  # AF_INET
                ipv4.append(a.address)
            elif a.family == 23: # AF_INET6
                ipv6.append(a.address)
            elif a.family == -1: # MAC
                mac = a.address

        if_stat = stats.get(name)
        is_up = if_stat.isup if if_stat else False
        speed = if_stat.speed if if_stat else 0
        
        is_wifi = "wi-fi" in name.lower() or "wifi" in name.lower() or "wlan" in name.lower()
        has_lan_ip = any(ip.startswith("192.168.") or ip.startswith("10.") for ip in ipv4)

        if_entry = {
            "name": name,
            "is_wifi": is_wifi,
            "is_up": is_up,
            "speed_mbps": speed,
            "ipv4": ", ".join(ipv4) if ipv4 else "None",
            "ipv6": ", ".join(ipv6[:1]) if ipv6 else "None",
            "mac": mac,
            "active": is_up and has_lan_ip
        }
        interfaces.append(if_entry)
        
        if is_wifi and has_lan_ip and is_up:
            active_wifi = if_entry

    return {
        "active_wifi": active_wifi,
        "all_interfaces": interfaces
    }

def get_scapy_wifi_interfaces() -> List[str]:
    """
    Returns Scapy-compatible interface choices formatted for clean Streamlit selectboxes.
    The active Wi-Fi adapter (e.g. WiFi 3) is automatically placed first!
    """
    try:
        import scapy.all as scapy
        options = []
        wifi_picks = []
        
        for iface_key in scapy.conf.ifaces:
            iface_obj = scapy.conf.ifaces[iface_key]
            friendly_name = getattr(iface_obj, 'name', '') or str(iface_key)
            desc = getattr(iface_obj, 'description', '')
            ip = getattr(iface_obj, 'ip', '') or ''
            
            # Format label cleanly: "WiFi 3 | 192.168.29.207 | Intel(R) Wi-Fi 6E AX211 160MHz"
            label = f"{friendly_name} | {ip} | {desc}" if ip else f"{friendly_name} | {desc}"
            
            # Priority to active Wi-Fi
            if ("wifi" in friendly_name.lower() or "wi-fi" in desc.lower()) and (ip.startswith("192.168.") or ip.startswith("10.")):
                wifi_picks.insert(0, label)
            elif "wifi" in friendly_name.lower() or "wi-fi" in desc.lower():
                wifi_picks.append(label)
            else:
                options.append(label)
                
        return wifi_picks + options if (wifi_picks or options) else ["Default"]
    except Exception:
        return ["Default"]
