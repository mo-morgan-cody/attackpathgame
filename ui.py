#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AttackPath Analyzer - a single-file tkinter app.

Run it:      python attackpath.py
Options:     --size 1366x768      --algorithm astar

A corporate network is a directed graph: every device is a node, every edge is
one step an attacker can take. A step costs 0.6 * difficulty + 0.4 * (10 * (1 -
probability)), so a cheap step is one that is easy and likely to work.

The window draws the graph, replays four searches over it, counts what each one
opened, and lets you click a device to lock it and see the cheapest attack
recomputed around the lock.

Everything lives in this file: the network data, the search algorithms, the
geometry, the Arabic shaping and the tkinter interface. Standard library only.
"""

import argparse                                  # مكتبة قراءة الـ options من الـ terminal (--size, --algorithm)
import heapq                                     # طابور أولوية (بيطلّع الأصغر أول) بنستخدمه في Greedy و A*
import math                                      # دوال رياضة (cos, sin, hypot) للرسم
import sys                                       # معلومات النظام (نعرف احنا على ويندوز ولا لأ)
import time                                      # عشان نقيس الزمن
import tkinter as tk                             # مكتبة الواجهة الأساسية
import tkinter.font as tkfont                    # التعامل مع الخطوط
import unicodedata                               # بيعرّفنا نوع الحرف (علامة تشكيل ولا حرف)
from collections import deque                    # طابور سريع من الطرفين، بنستخدمه في BFS

# --------------------------------------------------------------------------
# Network data: 18 devices, 48 possible steps, internet -> crown jewels.
# --------------------------------------------------------------------------
NODES = [                                        # قايمة الأجهزة: (id, الاسم المعروض, النوع)
    ("INTERNET", "Internet", "internet"),        # نقطة البداية
    ("WEB", "Public Web Server", "dmz"),         # سيرفر الويب العام (منطقة معزولة)
    ("VPN", "VPN Gateway", "dmz"),               # بوابة الـ VPN
    ("MAIL", "Mail Server", "dmz"),              # سيرفر الإيميل
    ("DNS", "DNS Server", "dmz"),                # سيرفر الـ DNS
    ("SALES", "Sales Laptop", "internal"),       # لابتوب المبيعات (شبكة داخلية)
    ("HRWS", "HR Workstation", "internal"),      # جهاز الموارد البشرية
    ("DEVSVR", "Dev Server", "internal"),        # سيرفر التطوير
    ("CI", "CI/CD Server", "internal"),          # سيرفر النشر الآلي
    ("JUMP", "Jump Host", "internal"),           # جهاز وسيط للدخول
    ("ITWS", "IT Admin Workstation", "internal"),  # جهاز أدمن الـ IT
    ("FILESRV", "File Server", "internal"),      # سيرفر الملفات
    ("MON", "Monitoring Server", "internal"),    # سيرفر المراقبة
    ("DBSRV", "Database Server", "internal"),    # سيرفر الداتابيز
    ("ERP", "ERP Server", "internal"),           # سيرفر الـ ERP
    ("DC", "Domain Controller", "internal"),     # الـ Domain Controller
    ("BACKUP", "Backup Server", "internal"),     # سيرفر النسخ الاحتياطي
    ("CORE", "Core Database", "crown"),          # الهدف: الداتابيز الأساسية
]                                                # قفلنا قايمة الأجهزة

EDGES = [                                        # الخطوط: (من, إلى, الصعوبة, احتمال النجاح)
    ("INTERNET", "WEB", 3, 0.2), ("INTERNET", "VPN", 1, 0.3),      # خطوط خارجة من INTERNET
    ("INTERNET", "MAIL", 4, 0.2), ("INTERNET", "DNS", 1, 0.6),     # كمان من INTERNET
    ("INTERNET", "SALES", 1, 0.5), ("WEB", "DEVSVR", 2, 0.25),     # INTERNET->SALES و WEB->DEVSVR
    ("WEB", "MON", 2, 0.15), ("WEB", "DBSRV", 5, 0.15),            # خطوط من WEB
    ("WEB", "CI", 4, 0.15), ("VPN", "JUMP", 1, 0.3),               # WEB->CI و VPN->JUMP
    ("VPN", "ITWS", 3, 0.15), ("VPN", "FILESRV", 1, 0.4),          # خطوط من VPN
    ("VPN", "CI", 2, 0.2), ("MAIL", "HRWS", 1, 0.35),              # VPN->CI و MAIL->HRWS
    ("MAIL", "ERP", 2, 0.15), ("MAIL", "ITWS", 2, 0.2),            # خطوط من MAIL
    ("MAIL", "MON", 2, 0.2), ("DNS", "VPN", 1, 0.5),               # MAIL->MON و DNS->VPN
    ("DNS", "WEB", 1, 0.3), ("SALES", "FILESRV", 1, 0.35),         # DNS->WEB و SALES->FILESRV
    ("SALES", "HRWS", 1, 0.25), ("SALES", "VPN", 2, 0.25),         # خطوط من SALES
    ("HRWS", "FILESRV", 2, 0.2), ("HRWS", "ITWS", 2, 0.15),        # خطوط من HRWS
    ("HRWS", "ERP", 3, 0.25), ("JUMP", "ITWS", 1, 0.45),           # HRWS->ERP و JUMP->ITWS
    ("MON", "ITWS", 1, 0.45), ("MON", "JUMP", 1, 0.35),            # خطوط من MON
    ("ITWS", "FILESRV", 1, 0.3), ("ITWS", "ERP", 3, 0.2),          # خطوط من ITWS
    ("DBSRV", "ERP", 2, 0.25), ("ITWS", "DC", 2, 0.15),            # DBSRV->ERP و ITWS->DC
    ("ITWS", "BACKUP", 2, 0.2), ("CI", "DC", 5, 0.2),              # ITWS->BACKUP و CI->DC
    ("CI", "BACKUP", 5, 0.15), ("JUMP", "DC", 6, 0.25),            # CI->BACKUP و JUMP->DC
    ("JUMP", "BACKUP", 6, 0.15), ("FILESRV", "BACKUP", 2, 0.2),    # JUMP->BACKUP و FILESRV->BACKUP
    ("FILESRV", "DC", 7, 0.15), ("DEVSVR", "DC", 7, 0.25),         # FILESRV->DC و DEVSVR->DC
    ("DEVSVR", "BACKUP", 6, 0.2), ("DBSRV", "DC", 3, 0.15),        # DEVSVR->BACKUP و DBSRV->DC
    ("DBSRV", "BACKUP", 5, 0.25), ("ERP", "DC", 4, 0.2),           # DBSRV->BACKUP و ERP->DC
    ("ERP", "CORE", 8, 0.15), ("DC", "CORE", 1, 0.2),              # خطوط توصل للـ CORE
    ("DC", "BACKUP", 2, 0.2), ("BACKUP", "CORE", 1, 0.45),         # DC->BACKUP و BACKUP->CORE
]                                                # قفلنا قايمة الخطوط

START, TARGET = "INTERNET", "CORE"               # البداية والهدف
KINDS = {                                        # اسم عربي لكل نوع جهاز (للـ legend)
    "internet": "إنترنت",                        # نوع الإنترنت
    "dmz": "منطقة معزولة",                       # نوع الـ DMZ
    "internal": "شبكة داخلية",                   # نوع الشبكة الداخلية
    "crown": "هدف حاسم",                         # نوع الهدف
}                                                # قفلنا القاموس


def step_cost(difficulty, probability):          # بتحسب تكلفة خطوة هجوم واحدة
    """Cost of one attack step: lower means easier for the attacker."""
    return round(0.6 * difficulty + 0.4 * (10.0 * (1.0 - probability)), 2)  # صعوبة 60% + عدم الاحتمال 40%، مقرّبة لرقمين


class Network:                                   # كلاس بيمثل الشبكة كلها
    """Directed graph of devices plus the adjacency table the searches use."""

    def __init__(self, nodes, edges, start=START, target=TARGET):  # الـ constructor
        self.nodes = {n[0]: n for n in nodes}    # قاموس: id الجهاز -> بياناته
        self.order = [n[0] for n in nodes]       # ترتيب الأجهزة الأصلي
        self.edges = [e for e in edges]          # نسخة من الخطوط
        self.start, self.target = start, target  # نحفظ البداية والهدف
        self.adj = {n: [] for n in self.order}   # جدول الجيران: لكل جهاز قايمة فاضية في الأول
        self.edge_cost = {}                      # قاموس تكلفة كل خط (من, إلى)
        for src, dst, difficulty, probability in self.edges:  # نلف على كل خط
            cost = step_cost(difficulty, probability)         # نحسب تكلفته
            self.adj[src].append((dst, cost))    # نضيف الجار وتكلفته في جدول الجيران
            self.edge_cost[(src, dst)] = cost    # ونخزن التكلفة بالزوج (من, إلى)

    def successors(self, node):                  # بترجّع جيران الجهاز
        return self.adj[node]                    # قايمة (جار، تكلفة)

    def cost(self, src, dst):                    # تكلفة خط معين
        return self.edge_cost[(src, dst)]        # نجيبها من القاموس

    def path_cost(self, path):                   # تكلفة مسار كامل
        return round(sum(self.cost(a, b) for a, b in zip(path, path[1:])), 2)  # نجمع تكلفة كل زوج متتالي

    def label(self, node):                       # الاسم المعروض للجهاز
        return self.nodes[node][1]               # العنصر رقم 1 هو الاسم

    def kind(self, node):                        # نوع الجهاز
        return self.nodes[node][2]               # العنصر رقم 2 هو النوع

    def without(self, removed):                  # نسخة من الشبكة من غير جهاز (للحجب)
        """Copy of the network with one device deleted (patch analysis)."""
        nodes = [self.nodes[n] for n in self.order if n != removed]  # كل الأجهزة ما عدا المحذوف
        edges = [e for e in self.edges if removed not in (e[0], e[1])]  # نشيل أي خط له علاقة بالمحذوف
        return Network(nodes, edges, self.start, self.target)  # نبني شبكة جديدة

    def __len__(self):                           # عشان len(net) تشتغل
        return len(self.nodes)                   # عدد الأجهزة


# --------------------------------------------------------------------------
# Search algorithms. Each records the order in which it opened devices, so the
# window can replay the real run one device per frame.
# --------------------------------------------------------------------------
class Result:                                    # كلاس بيحمل نتيجة أي بحث
    def __init__(self, name, path=None, expanded=0, dead_ends=0, trace=None,
                 dead_end_nodes=None):           # الـ constructor
        self.name = name                         # اسم الخوارزمية
        self.path = path                         # المسار اللي لقيناه
        self.expanded = expanded                 # عدد الأجهزة اللي اتفتحت
        self.dead_ends = dead_ends               # عدد الطرق المسدودة
        self.trace = trace or []                 # ترتيب فتح الأجهزة (للأنيميشن)
        self.dead_end_nodes = dead_end_nodes or []  # أسماء الأجهزة المسدودة

    def cost(self, net):                         # تكلفة المسار
        return None if self.path is None else net.path_cost(self.path)  # لو مفيش مسار نرجّع None

    @property
    def hops(self):                              # عدد القفزات (بتتنادى من غير أقواس)
        return None if self.path is None else len(self.path) - 1  # عدد الأجهزة - 1


def rebuild(parent, node):                       # بتبني المسار من قاموس الأب
    path = [node]                                # نبدأ من الهدف
    while parent[path[-1]] is not None:          # طول ما لسه فيه أب
        path.append(parent[path[-1]])            # نضيف أب آخر جهاز
    return list(reversed(path))                  # نعكس القايمة عشان تبقى من البداية للهدف


def bfs(net):                                    # بحث بالعرض
    """Breadth-first: the shallowest attack, cost ignored."""
    res = Result("BFS")                          # نجهز كائن النتيجة
    queue = deque([net.start])                   # الطابور فيه البداية
    parent = {net.start: None}                   # قاموس الأب، البداية ملهاش أب
    while queue:                                 # طول ما الطابور مش فاضي
        node = queue.popleft()                   # ناخد أول جهاز (FIFO)
        res.expanded += 1                        # زوّد عداد المفتوح
        res.trace.append(node)                   # سجّله في الأنيميشن
        if node == net.target:                   # لو الهدف
            res.path = rebuild(parent, net.target)  # نبني المسار
            return res                           # ونرجّع النتيجة
        for nxt, _cost in net.successors(node):  # لكل جار (التكلفة متتجاهلة)
            if nxt not in parent:                # لو أول مرة نشوفه
                parent[nxt] = node               # نسجل أبوه
                queue.append(nxt)                # ونحطه في الطابور
    return res                                   # مفيش مسار


def dfs_paths(net, max_depth=5):                 # بتجمع كل المسارات لحد عمق معين
    """Every simple attack path with at most `max_depth` steps."""
    found = []                                   # المسارات اللي لقيناها

    def walk(node, path, visited):               # دالة recursive بتمشي في العمق
        if node == net.target:                   # لو وصلنا للهدف
            found.append(list(path))             # نخزن نسخة من المسار
            return                               # ونرجع
        if len(path) - 1 >= max_depth:           # لو وصلنا أقصى عمق
            return                               # نقف
        for nxt, _cost in net.successors(node):  # لكل جار
            if nxt not in visited:               # لو مش في المسار الحالي
                visited.add(nxt)                 # نعلّمه
                path.append(nxt)                 # نضيفه للمسار
                walk(nxt, path, visited)         # ننزل جواه
                path.pop()                       # نرجع خطوة (backtrack)
                visited.remove(nxt)              # ونشيل العلامة

    walk(net.start, [net.start], {net.start})    # نبدأ من البداية
    return found                                 # نرجّع كل المسارات


def dfs(net, max_depth=5):                       # بحث بالعمق
    """Depth-first: the first complete path it stumbles on, plus the count."""
    paths = dfs_paths(net, max_depth)            # نجمع كل المسارات
    res = Result("DFS")                          # نجهز النتيجة
    res.path = paths[0] if paths else None       # أول مسار لقيناه (أو None)
    res.expanded = len(paths)                    # هنا "expanded" = عدد المسارات
    return res                                   # نرجّع النتيجة


def greedy(net):                                 # Greedy best-first
    """Greedy best-first: opens whatever looks cheapest next. Walks into walls."""
    def score(node):                             # التقدير: أرخص خط خارج
        if node == net.target:                   # الهدف
            return 0.0                           # تقديره صفر
        costs = [c for _nxt, c in net.successors(node)]  # تكاليف الخطوط الخارجة
        return round(min(costs), 2) if costs else 0.0    # أقلها، أو صفر لو مفيش

    res = Result("Greedy")                       # نجهز النتيجة
    counter = 0                                  # عداد لكسر التعادل في الـ heap
    frontier = [(score(net.start), counter, net.start, None)]  # (تقدير، عداد، جهاز، أبوه)
    parent = {net.start: None}                   # قاموس الأب
    opened = {net.start}                         # الأجهزة اللي دخلت الطابور
    while frontier:                              # طول ما فيه مرشحين
        _s, _c, node, par = heapq.heappop(frontier)  # نطلّع صاحب أقل تقدير
        res.expanded += 1                        # زوّد المفتوح
        res.trace.append(node)                   # سجّل للأنيميشن
        if par is not None:                      # لو له أب
            parent[node] = par                   # نسجله
        if node == net.target:                   # لو الهدف
            res.path = rebuild(parent, net.target)  # نبني المسار
            return res                           # ونرجّع
        fresh = [(nxt, c) for nxt, c in net.successors(node) if nxt not in opened]  # الجيران الجداد بس
        if not fresh:                            # لو مفيش جيران جداد
            res.dead_ends += 1                   # ده طريق مسدود
            res.dead_end_nodes.append(node)      # نسجل اسمه
            continue                             # نكمل
        for nxt, _cost in fresh:                 # لكل جار جديد
            opened.add(nxt)                      # نعلّمه
            counter += 1                         # نزوّد العداد
            heapq.heappush(frontier, (score(nxt), counter, nxt, node))  # نحطه في الـ heap
    return res                                   # مفيش مسار


def astar(net, h):                               # A*
    """A*: f = g + h, where g is the real cost walked so far."""
    res = Result("A*")                           # نجهز النتيجة
    counter = 0                                  # عداد كسر التعادل
    frontier = [(h(net.start), counter, 0.0, net.start)]  # (f, عداد, g, جهاز)
    best = {net.start: 0.0}                      # أفضل g معروف لكل جهاز
    parent = {net.start: None}                   # قاموس الأب
    closed = set()                               # الأجهزة اللي خلصنا منها
    while frontier:                              # طول ما فيه مرشحين
        _f, _c, g, node = heapq.heappop(frontier)  # نطلّع أقل f
        if node in closed:                       # لو خلصنا منه قبل كده
            continue                             # نتجاهله
        closed.add(node)                         # نقفله
        res.expanded += 1                        # زوّد المفتوح
        res.trace.append(node)                   # سجّل للأنيميشن
        if node == net.target:                   # لو الهدف
            res.path = rebuild(parent, net.target)  # نبني المسار
            return res                           # ونرجّع
        for nxt, cost in net.successors(node):   # لكل جار
            if nxt in closed:                    # لو مقفول
                continue                         # نتجاهله
            new_g = round(g + cost, 2)           # g الجديد = اللي دفعناه + تكلفة الخط
            if new_g < best.get(nxt, float("inf")):  # لو ده أرخص طريق للجار لحد دلوقتي
                best[nxt] = new_g                # نحدّث أفضل g
                parent[nxt] = node               # نحدّث الأب
                counter += 1                     # نزوّد العداد
                heapq.heappush(frontier, (round(new_g + h(nxt), 2), counter, new_g, nxt))  # نحطه بـ f = g + h
    return res                                   # مفيش مسار


def dijkstra(net):                               # دايكسترا
    """A* with h = 0: the reference answer for the cheapest attack."""
    out = astar(net, lambda _node: 0.0)          # A* بتقدير صفر = Dijkstra
    return Result("Dijkstra", out.path, out.expanded, out.dead_ends, out.trace,
                  out.dead_end_nodes)            # نلفّ النتيجة باسم Dijkstra


def hops_to_target(net):                         # عدد القفزات من كل جهاز للهدف
    """Hop distance from every device to the target (reverse BFS, no costs)."""
    reverse = {n: [] for n in net.order}         # الخطوط معكوسة
    for src, dst, _d, _p in net.edges:           # لكل خط
        reverse[dst].append(src)                 # نعكسه: الوجهة تعرف مين جاي منها
    dist = {net.target: 0}                       # المسافة من الهدف لنفسه صفر
    queue = deque([net.target])                  # نبدأ BFS من الهدف
    while queue:                                 # طول ما فيه أجهزة
        node = queue.popleft()                   # ناخد أول جهاز
        for prev in reverse[node]:               # لكل جهاز بيوصل له
            if prev not in dist:                 # لو أول مرة
                dist[prev] = dist[node] + 1      # مسافته = مسافة الجار + 1
                queue.append(prev)               # نحطه في الطابور
    return dist                                  # نرجّع القاموس


def heuristic(net):                              # بتبني دالة التقدير h للشبكة
    """h(n) = cheapest step x hops left, plus the cheapest step into the target.

    Counting one hop less in the first term keeps the estimate admissible and
    consistent, so A* still returns the cheapest path.
    """
    min_edge = min((step_cost(d, p) for _s, _t, d, p in net.edges), default=0.0)  # أرخص خط في الشبكة كلها
    last_step = min((step_cost(d, p) for _s, t, d, p in net.edges if t == net.target),
                    default=0.0)                 # أرخص خط بيدخل الهدف
    left = hops_to_target(net)                   # القفزات المتبقية لكل جهاز

    def h(node):                                 # دالة التقدير لجهاز
        k = left.get(node)                       # قفزاته للهدف
        if k is None:                            # لو مفيش طريق
            return float("inf")                  # تقدير لا نهائي
        if k == 0:                               # لو ده الهدف
            return 0.0                           # صفر
        return round(min_edge * (k - 1) + last_step, 2)  # أرخص خط × (القفزات-1) + أرخص خطوة أخيرة

    return h                                     # نرجّع الدالة نفسها


def cheapest_cost(net):                          # أرخص تكلفة هجوم
    res = dijkstra(net)                          # نشغّل Dijkstra
    return res.cost(net) if res.path else None   # نرجّع تكلفته أو None


def patch_rows(net):                             # ترتيب الأجهزة حسب فايدة تحصينها
    """Remove each device in turn, recompute the cheapest attack, rank the win."""
    before = cheapest_cost(net)                  # التكلفة قبل أي حجب
    rows = []                                    # الصفوف
    for node in net.order:                       # لكل جهاز
        if node in (net.start, net.target):      # البداية والهدف مايتحجبوش
            continue                             # نتخطاهم
        after = cheapest_cost(net.without(node)) # التكلفة بعد حجب الجهاز ده
        delta = None if after is None else round(after - before, 2)  # الفرق (None = الهدف بقى مقفول)
        rows.append((-(delta if delta is not None else 1e9), node, delta))  # مفتاح ترتيب: الأكبر فرق الأول
    rows.sort()                                  # رتّب
    return before, [(net.label(node), delta) for _rank, node, delta in rows]  # نرجّع (الأساس، [(اسم، فرق)])


ALGORITHMS = {                                   # أسماء الخوارزميات: (عربي, إنجليزي)
    "bfs": ("اتساع أول", "BFS"),                 # BFS
    "dfs": ("عمق أول", "DFS"),                   # DFS
    "greedy": ("أفضل جشع", "Greedy"),            # Greedy
    "astar": ("أفضل تقدير", "A*"),               # A*
    "dijkstra": ("دايكسترا", "Dijkstra"),        # Dijkstra
}                                                # قفلنا القاموس
BUTTONS = ["bfs", "dfs", "greedy", "astar"]      # الأزرار اللي بتظهر في الواجهة
DFS_DEPTH = 5                                    # أقصى عمق لـ DFS


# --------------------------------------------------------------------------
# Arabic shaping. Tk 8.6 draws what it is given strictly left to right, so the
# letters are joined and reordered here and the renderer only has to draw
# Arabic Presentation Forms in visual order. (Extracted from the project's
# arabic_text module; the tables and rules are unchanged.)
# --------------------------------------------------------------------------
TATWEEL = "\u0640"                               # حرف التطويل (ـ) بيمد الكلمة
LAM = "\u0644"                                   # حرف اللام (ل)

# Letters that join only to the letter before them (they take isolated / final).
_R_JOIN = set("\u0627\u0623\u0625\u0622\u062f\u0630\u0631\u0632\u0648\u0624\u0629\u0649")  # حروف بتتصل بالحرف اللي قبلها بس (ا د ذ ر ز و ...)
# The hamza on its own never joins.
_U_JOIN = set("\u0621")                          # الهمزة (ء) عمرها ما بتتصل

_ALEFS = set("\u0622\u0623\u0625\u0627")  # آ أ إ ا  # كل أنواع الألف (للام-ألف)

# char -> (isolated, final, initial, medial); None where the form does not exist
_FORMS = {                                       # جدول شكل كل حرف: (منفصل، آخر، أول، وسط)
    "\u0621": ("\ufe80", None, None, None),            # ء
    "\u0622": ("\ufe81", "\ufe82", None, None),        # آ
    "\u0623": ("\ufe83", "\ufe84", None, None),        # أ
    "\u0624": ("\ufe85", "\ufe86", None, None),        # ؤ
    "\u0625": ("\ufe87", "\ufe88", None, None),        # إ
    "\u0626": ("\ufe89", "\ufe8a", "\ufe8b", "\ufe8c"),  # ئ
    "\u0627": ("\ufe8d", "\ufe8e", None, None),        # ا
    "\u0628": ("\ufe8f", "\ufe90", "\ufe91", "\ufe92"),  # ب
    "\u0629": ("\ufe93", "\ufe94", None, None),        # ة
    "\u062a": ("\ufe95", "\ufe96", "\ufe97", "\ufe98"),  # ت
    "\u062b": ("\ufe99", "\ufe9a", "\ufe9b", "\ufe9c"),  # ث
    "\u062c": ("\ufe9d", "\ufe9e", "\ufe9f", "\ufea0"),  # ج
    "\u062d": ("\ufea1", "\ufea2", "\ufea3", "\ufea4"),  # ح
    "\u062e": ("\ufea5", "\ufea6", "\ufea7", "\ufea8"),  # خ
    "\u062f": ("\ufea9", "\ufeaa", None, None),        # د
    "\u0630": ("\ufeab", "\ufeac", None, None),        # ذ
    "\u0631": ("\ufead", "\ufeae", None, None),        # ر
    "\u0632": ("\ufeaf", "\ufeb0", None, None),        # ز
    "\u0633": ("\ufeb1", "\ufeb2", "\ufeb3", "\ufeb4"),  # س
    "\u0634": ("\ufeb5", "\ufeb6", "\ufeb7", "\ufeb8"),  # ش
    "\u0635": ("\ufeb9", "\ufeba", "\ufebb", "\ufebc"),  # ص
    "\u0636": ("\ufebd", "\ufebe", "\ufebf", "\ufec0"),  # ض
    "\u0637": ("\ufec1", "\ufec2", "\ufec3", "\ufec4"),  # ط
    "\u0638": ("\ufec5", "\ufec6", "\ufec7", "\ufec8"),  # ظ
    "\u0639": ("\ufec9", "\ufeca", "\ufecb", "\ufecc"),  # ع
    "\u063a": ("\ufecd", "\ufece", "\ufecf", "\ufed0"),  # غ
    "\u0641": ("\ufed1", "\ufed2", "\ufed3", "\ufed4"),  # ف
    "\u0642": ("\ufed5", "\ufed6", "\ufed7", "\ufed8"),  # ق
    "\u0643": ("\ufed9", "\ufeda", "\ufedb", "\ufedc"),  # ك
    "\u0644": ("\ufedd", "\ufede", "\ufedf", "\ufee0"),  # ل
    "\u0645": ("\ufee1", "\ufee2", "\ufee3", "\ufee4"),  # م
    "\u0646": ("\ufee5", "\ufee6", "\ufee7", "\ufee8"),  # ن
    "\u0647": ("\ufee9", "\ufeea", "\ufeeb", "\ufeec"),  # ه
    "\u0648": ("\ufeed", "\ufeee", None, None),        # و
    "\u0649": ("\ufeef", "\ufef0", None, None),        # ى
    "\u064a": ("\ufef1", "\ufef2", "\ufef3", "\ufef4"),  # ي
}                                                # قفلنا جدول الأشكال

# alef -> (lam-alef isolated, lam-alef final)
_LAM_ALEF = {                                    # شكل "لا" المدموجة (لام+ألف)
    "\u0622": ("\ufef5", "\ufef6"),              # لآ
    "\u0623": ("\ufef7", "\ufef8"),              # لأ
    "\u0625": ("\ufef9", "\ufefa"),              # لإ
    "\u0627": ("\ufefb", "\ufefc"),              # لا
}                                                # قفلنا القاموس

_MIRROR = {                                      # الأقواس اللي لازم تتعكس في النص العربي
    "(": ")", ")": "(", "[": "]", "]": "[", "{": "}", "}": "{",  # الأقواس العادية
    "<": ">", ">": "<", "\u00ab": "\u00bb", "\u00bb": "\u00ab",  # الأقواس الزاوية و « »
}                                                # قفلنا القاموس


def _joining_type(ch: str) -> str:               # بتحدد نوع اتصال الحرف
    """D = joins both ways, R = joins only backwards, U = never joins."""
    if ch == TATWEEL:                            # لو تطويل
        return "C"                               # نوعه C (بيوصل الاتنين)
    if ch in _U_JOIN:                            # لو همزة
        return "U"                               # عمره ما بيتصل
    if ch in _R_JOIN:                            # لو من حروف الاتصال من ورا بس
        return "R"                               # نوع R
    if ch in _FORMS:                             # أي حرف عربي تاني
        return "D"                               # بيتصل من الاتنين
    return "U"                                   # أي حاجة تانية ماتتصلش


def _is_mark(ch: str) -> bool:                   # هل ده علامة تشكيل؟
    """Harakat, Quranic marks and the like: transparent for joining."""
    if ch == TATWEEL:                            # التطويل مش علامة
        return False                             # لأ
    o = ord(ch)                                  # رقم الحرف في Unicode
    if 0x0610 <= o <= 0x061A or 0x064B <= o <= 0x065F or 0x0670 == o:  # نطاقات التشكيل
        return True                              # علامة
    if 0x06D6 <= o <= 0x06ED:                    # علامات قرآنية
        return True                              # علامة
    if 0x08D3 <= o <= 0x08FF:                    # علامات إضافية
        return True                              # علامة
    return unicodedata.category(ch) in ("Mn", "Me")  # أي علامة مش بتاخد مساحة


def _is_arabic(ch: str) -> bool:                 # هل ده حرف عربي؟
    o = ord(ch)                                  # رقم الحرف
    if 0x0660 <= o <= 0x0669 or 0x06F0 <= o <= 0x06F9:   # Arabic-Indic digits
        return False                                     # stay left-to-right  # الأرقام تفضل من الشمال لليمين
    return (0x0600 <= o <= 0x06FF or 0x0750 <= o <= 0x077F
            or 0x08A0 <= o <= 0x08FF or 0xFB50 <= o <= 0xFDFF
            or 0xFE70 <= o <= 0xFEFF)            # لو جوه أي نطاق عربي نرجّع True


def _tokens(text: str):                          # بتقسم النص لقطع: عربي / مسافة / غيره
    """Split into runs: ("ar"|"sp"|"other", substring), preserving order."""
    out = []                                     # القطع
    for ch in text:                              # لكل حرف
        kind = "sp" if ch.isspace() else ("ar" if _is_arabic(ch) else "other")  # نحدد نوعه
        if out and out[-1][0] == kind:           # لو نفس نوع آخر قطعة
            out[-1] = (kind, out[-1][1] + ch)    # نلزقه فيها
        else:                                    # غير كده
            out.append((kind, ch))               # نبدأ قطعة جديدة
    return out                                   # نرجّع القطع


def _items(run: str):                            # بتحوّل قطعة عربي لعناصر حروف
    """Break an Arabic run into letter items, resolving lam-alef and marks."""
    items = []                                   # العناصر
    i = 0                                        # مؤشر الحرف
    n = len(run)                                 # طول القطعة
    while i < n:                                 # طول ما لسه حروف
        ch = run[i]                              # الحرف الحالي
        if _is_mark(ch):                         # لو تشكيل
            i += 1                               # نعدّي
            continue                             # transparent, and dropped  # ونتجاهله
        if ch == LAM and i + 1 < n and run[i + 1] in _ALEFS:  # لو لام وبعدها ألف
            items.append({"kind": "ligature", "alef": run[i + 1], "jt": "R"})  # نعملهم عنصر واحد "لا"
            i += 2                               # نعدّي الاتنين
            continue                             # نكمل
        jt = _joining_type(ch)                   # نوع اتصال الحرف
        if jt in ("D", "R"):                     # لو حرف بيتصل
            items.append({"kind": "letter", "ch": ch, "jt": jt})  # نضيفه كحرف
        else:                                    # غير كده
            items.append({"kind": "raw", "ch": ch, "jt": jt})     # نضيفه زي ما هو
        i += 1                                   # نروح للحرف اللي بعده
    return items                                 # نرجّع العناصر


def _shape_run(run: str) -> str:                 # بتشكّل قطعة عربي واحدة
    """One Arabic run, logical order in, visual order out."""
    items = _items(run)                          # نجهز العناصر
    glyphs = []                                  # الأشكال النهائية
    for idx, it in enumerate(items):             # لكل عنصر
        prev_jt = items[idx - 1]["jt"] if idx else None  # نوع اتصال اللي قبله
        next_jt = items[idx + 1]["jt"] if idx + 1 < len(items) else None  # نوع اتصال اللي بعده
        joins_prev = it["jt"] in ("D", "R") and prev_jt in ("D", "C")  # هل بيتصل باللي قبله؟
        joins_next = it["jt"] == "D" and next_jt in ("D", "R", "C")    # هل بيتصل باللي بعده؟

        if it["kind"] == "ligature":             # لو "لا"
            isolated, final = _LAM_ALEF[it["alef"]]  # شكليها
            glyph = final if joins_prev else isolated  # آخر لو متصلة بما قبلها، وإلا منفصلة
        elif it["kind"] == "letter":             # لو حرف عادي
            isolated, final, initial, medial = _FORMS[it["ch"]]  # أشكاله الأربعة
            if joins_prev and joins_next and medial:  # متصل من الاتنين
                glyph = medial                   # شكل الوسط
            elif joins_prev and final:           # متصل باللي قبله بس
                glyph = final                    # شكل الآخر
            elif joins_next and initial:         # متصل باللي بعده بس
                glyph = initial                  # شكل الأول
            else:                                # مش متصل
                glyph = isolated                 # شكل منفصل
        else:                                    # حرف خام (مش عربي بيتشكل)
            glyph = it["ch"]                     # نسيبه زي ما هو
        glyphs.append(glyph)                     # نضيف الشكل
    glyphs.reverse()                             # نعكس الترتيب عشان يتعرض من الشمال لليمين
    return "".join(glyphs)                       # نلصق الحروف


def _shape_other(run: str) -> str:               # بتتعامل مع قطع الإنجليزي والأرقام
    """A Latin / digit run: keep its own order, mirror bare brackets."""
    if any(ch.isalnum() for ch in run):          # لو فيها حروف أو أرقام
        return run                               # نسيبها زي ما هي
    return "".join(_MIRROR.get(ch, ch) for ch in run)  # لو رموز بس نعكس الأقواس


ENABLED = False      # set False if a future Tk build starts shaping Arabic itself  # اتغيرت لـ False: الـ Tk بتاعك بيشكّل العربي لوحده فمش محتاجين نشكله احنا


def shape(text: str) -> str:                     # الدالة الرئيسية اللي بتجهز أي نص عربي للعرض
    """Return `text` ready to be drawn left-to-right by a renderer with no bidi.

    Pure-Arabic input comes back shaped and in visual order. Input with no
    Arabic is returned unchanged. Already-shaped input is returned unchanged.
    """
    if not ENABLED or not text:                  # لو التشكيل مقفول أو النص فاضي
        return text                              # نرجّع النص زي ما هو (ده اللي هيحصل دلوقتي)
    if any(0xFE70 <= ord(ch) <= 0xFEFF for ch in text):  # لو النص متشكل قبل كده
        return text                       # already shaped: leave alone  # نسيبه
    tokens = _tokens(text)                       # نقسم النص
    if not any(kind == "ar" for kind, _ in tokens):  # لو مفيش عربي
        return text                              # نرجّعه زي ما هو
    pieces = []                                  # القطع بعد المعالجة
    for kind, sub in tokens:                     # لكل قطعة
        if kind == "ar":                         # عربي
            pieces.append(_shape_run(sub))       # نشكّله
        elif kind == "other":                    # إنجليزي أو رموز
            pieces.append(_shape_other(sub))     # نعالجه
        else:                                    # مسافة
            pieces.append(sub)                   # نسيبها
    pieces.reverse()                      # right-to-left paragraph  # نعكس ترتيب القطع كلها
    return "".join(pieces)                       # نلصق ونرجّع

# --------------------------------------------------------------------------
# Palette. Dark navy surfaces, cyan for opened devices, gold for the cheapest
# route around the locks, green for the final path, red for locked devices and
# dead ends. Device kinds keep their own hue so the graph reads at a glance.
# --------------------------------------------------------------------------
BG = "#0B1B2B"                                   # لون خلفية النافذة
CANVAS_TOP, CANVAS_BOTTOM = "#0E2135", "#07131E"  # ألوان تدرج خلفية الرسم (فوق وتحت)
PANEL, PANEL_RAISED = "#10263A", "#16324A"       # ألوان الكروت والأزرار
TOOLBAR, STATUS = "#0D2135", "#091725"           # ألوان شريط الأدوات وشريط الحالة
BORDER, BORDER_SOFT, GRID = "#22405C", "#18334A", "#12293D"  # ألوان الحدود والشبكة
INK, INK_DIM, MUTED, ON_ACCENT = "#E8F2FA", "#B9CEDF", "#8299AD", "#04121E"  # ألوان النصوص
ACCENT, GOLD, GREEN, RED = "#7FD7FF", "#F5C451", "#2FD27A", "#FF5C5C"  # سماوي=مفتوح، دهبي=بديل، أخضر=نهائي، أحمر=مسدود
EDGE = "#27465F"                                 # لون الخطوط العادية
LOCKED_FILL, LOCKED_CROSS, LOCKED_TEXT = "#141E2B", "#C24E55", "#AFC2D2"  # ألوان الجهاز المحجوب
KIND_COLOUR = {"internet": "#5B9DFF", "dmz": "#FF9F45",
               "internal": "#3FD0C9", "crown": "#C08BFF"}  # لون خاص لكل نوع جهاز


def _rgb(colour):                                # بتحوّل لون hex لـ (r, g, b)
    colour = colour.lstrip("#")                  # نشيل علامة #
    return tuple(int(colour[i:i + 2], 16) for i in (0, 2, 4))  # كل رقمين hex = قيمة لون


def blend(front, back, amount):                  # بتخلط لونين
    """Mix `amount` of `front` into `back` (0 = back, 1 = front)."""
    a, b = _rgb(front), _rgb(back)               # نحوّل اللونين
    amount = max(0.0, min(1.0, amount))          # نحصر النسبة بين 0 و1
    return "#%02X%02X%02X" % tuple(int(round(b[i] + (a[i] - b[i]) * amount))
                                   for i in range(3))  # نحسب كل قناة ونرجّع hex


# --------------------------------------------------------------------------
# Geometry. Everything is a pure function of (width, height, network), so a
# resize only has to recompute numbers and repaint.
# --------------------------------------------------------------------------
def clamp(value, low, high):                     # بتحصر رقم بين حدين
    return max(low, min(high, value))            # مايقلش عن low ومايزيدش عن high


def metrics(width, height):                      # بتحسب أماكن وأحجام أجزاء النافذة
    """The window chrome: toolbar, canvas, side panel, status bar."""
    pad = clamp(round(width * 0.007), 6, 12)     # الهامش
    toolbar_h = clamp(round(height * 0.072), 52, 74)  # ارتفاع شريط الأدوات
    status_h = clamp(round(height * 0.032), 22, 30)   # ارتفاع شريط الحالة
    panel_w = clamp(round(width * 0.265), 300, 440)   # عرض اللوحة الجانبية
    cx, cy = pad, toolbar_h + pad                # بداية منطقة الرسم
    cw = width - panel_w - 2 * pad               # عرض منطقة الرسم
    ch = height - toolbar_h - status_h - 2 * pad # ارتفاع منطقة الرسم
    return {"pad": pad,
            "toolbar": (0, 0, width, toolbar_h),
            "canvas": (cx, cy, cw, ch),
            "panel": (cx + cw + pad, cy, panel_w, ch),
            "status": (0, height - status_h, width, status_h),
            "font_ui": int(clamp(round(height / 68), 10, 16))}  # قاموس بكل الأماكن + حجم الخط


def text_width(text, size, bold=False, arabic=False):  # بتقدّر عرض نص بالبكسل
    """Deterministic width estimate, good enough for layout and fitting."""
    if arabic:                                   # لو عربي
        return (len(text) * (0.72 if bold else 0.66) + 0.4) * size  # عرض تقريبي لكل حرف
    factor = 0.60 if bold else 0.56              # عرض الحرف الإنجليزي (أعرض لو bold)
    total = 0.0                                  # المجموع
    for ch in text:                              # لكل حرف
        if ch in "WM@%":                         # حروف عريضة
            total += factor * 1.18               # نزوّد
        elif ch in "iljI.,;:'|!()[] ":           # حروف رفيعة
            total += factor * 0.55               # ننقص
        elif ch.isupper():                       # حرف كابيتال
            total += factor * 1.06               # أعرض شوية
        else:                                    # حرف عادي
            total += factor                      # عرض عادي
    return total * size                          # نضرب في حجم الخط


def wrap_label(label, max_chars=15):             # بتقسم اسم الجهاز لسطرين لو طويل
    """Wrap a device name onto at most two lines, splitting between words."""
    if len(label) <= max_chars or " " not in label:  # لو قصير أو كلمة واحدة
        return [label]                           # سطر واحد
    words = label.split(" ")                     # نقسم لكلمات
    best, best_score = [label], None             # أحسن تقسيم لحد دلوقتي
    for i in range(1, len(words)):               # نجرب كل نقطة تقسيم
        left, right = " ".join(words[:i]), " ".join(words[i:])  # الشطرين
        score = max(len(left), len(right))       # أطول سطر
        if best_score is None or score < best_score:  # لو أحسن
            best, best_score = [left, right], score   # نحفظه
    return best                                  # نرجّع أحسن تقسيم


class Box:                                       # كلاس بيمثل مستطيل جهاز على الشاشة
    __slots__ = ("id", "label", "kind", "lines", "cx", "cy", "x0", "y0", "x1", "y1")  # بيوفر ذاكرة

    def __init__(self, node, label, kind, lines, cx, cy, w, h):  # الـ constructor
        self.id, self.label, self.kind, self.lines = node, label, kind, lines  # بيانات الجهاز
        self.cx, self.cy = cx, cy                # مركز المستطيل
        self.x0, self.y0, self.x1, self.y1 = cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2  # أركانه

    def contains(self, px, py):                  # هل النقطة جوه المستطيل؟ (للضغط بالماوس)
        return self.x0 <= px <= self.x1 and self.y0 <= py <= self.y1  # شرط الاحتواء


def _tiers(net):                                 # بتحدد عمود كل جهاز (بعده عن البداية)
    """Column index per device: hop distance from the start, target last."""
    dist = {net.start: 0}                        # البداية في العمود 0
    queue = [net.start]                          # BFS
    while queue:                                 # طول ما فيه أجهزة
        node = queue.pop(0)                      # أول جهاز
        for nxt, _c in net.successors(node):     # لكل جار
            if nxt not in dist:                  # لو أول مرة
                dist[nxt] = dist[node] + 1       # عموده = عمود أبوه + 1
                queue.append(nxt)                # نحطه في الطابور
    for node in net.order:                       # أي جهاز مش واصلين له
        dist.setdefault(node, max(dist.values(), default=0) + 1)  # نحطه في عمود بعد الأخير
    dist[net.target] = max(dist.values()) + 1    # الهدف دايماً في آخر عمود
    return dist                                  # نرجّع الأعمدة


def _columns(net, tiers):                        # بتجمع الأجهزة في أعمدة وترتبها لتقليل تقاطع الخطوط
    """Group devices by column, then order each column by edge barycentre."""
    columns = [[] for _ in range(max(tiers.values()) + 1)]  # قايمة أعمدة فاضية
    for node in net.order:                       # لكل جهاز
        columns[tiers[node]].append(node)        # نحطه في عموده
    for col in columns:                          # لكل عمود
        col.sort()                               # نرتبه أبجدياً مبدئياً

    def crossings(cols):                         # بتعد تقاطعات الخطوط
        total = 0                                # العداد
        for left, right in zip(cols, cols[1:]):  # لكل عمودين متجاورين
            li = {n: i for i, n in enumerate(left)}   # موضع كل جهاز في الشمال
            ri = {n: i for i, n in enumerate(right)}  # موضع كل جهاز في اليمين
            pairs = [(li[e[0]], ri[e[1]]) for e in net.edges if e[0] in li and e[1] in ri]  # الخطوط بين العمودين
            for i in range(len(pairs)):          # لكل خط
                for j in range(i + 1, len(pairs)):  # مع كل خط بعده
                    if (pairs[i][0] - pairs[j][0]) * (pairs[i][1] - pairs[j][1]) < 0:  # لو بيتقاطعوا
                        total += 1               # نزوّد العداد
        return total                             # عدد التقاطعات

    best, best_score = [list(c) for c in columns], crossings(columns)  # أحسن ترتيب لحد دلوقتي
    for sweep in range(4):                       # 4 مرات تحسين
        forward = sweep % 2 == 0                 # مرة للأمام ومرة للخلف
        order = range(1, len(columns)) if forward else range(len(columns) - 2, -1, -1)  # ترتيب الأعمدة
        for index in order:                      # لكل عمود
            ref = columns[index - 1] if forward else columns[index + 1]  # العمود المرجعي
            position = {n: i for i, n in enumerate(ref)}  # مواضع المرجع

            def key(node, _pos=position, _fwd=forward):  # مفتاح الترتيب: متوسط مواضع الجيران
                if _fwd:                         # لو ماشيين للأمام
                    anchors = [_pos[n] for n, _c in net.successors(node) if n in _pos]  # مواضع الجيران
                else:                            # لو للخلف
                    anchors = [_pos[e[0]] for e in net.edges
                               if e[1] == node and e[0] in _pos]  # مواضع اللي داخلين عليه
                return (sum(anchors) / len(anchors)) if anchors else -1.0  # المتوسط

            columns[index].sort(key=key)         # نرتب العمود بالمفتاح
        score = crossings(columns)               # نحسب التقاطعات بعد الترتيب
        if score < best_score:                   # لو أحسن
            best, best_score = [list(c) for c in columns], score  # نحفظه
    return best                                  # نرجّع أحسن ترتيب


def _cubic(p0, p1, p2, p3, steps=24):            # منحنى Bezier تكعيبي (للخطوط المنحنية)
    out = []                                     # النقط
    for i in range(steps + 1):                   # لكل نقطة على المنحنى
        t = i / steps                            # t من 0 لـ 1
        u = 1 - t                                # 1 - t
        out.append((u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0]
                    + t * t * t * p3[0],
                    u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1]
                    + t * t * t * p3[1]))        # معادلة Bezier لـ x و y
    return out                                   # نرجّع النقط


def _quad(p0, p1, p2, steps=24):                 # منحنى Bezier تربيعي
    out = []                                     # النقط
    for i in range(steps + 1):                   # لكل نقطة
        t = i / steps                            # t
        u = 1 - t                                # 1 - t
        out.append((u * u * p0[0] + 2 * u * t * p1[0] + t * t * p2[0],
                    u * u * p0[1] + 2 * u * t * p1[1] + t * t * p2[1]))  # معادلة المنحنى
    return out                                   # النقط


def _hits(points, boxes, pad=3.0):               # هل الخط بيخبط في أي جهاز؟
    for box in boxes:                            # لكل جهاز
        for x, y in points:                      # لكل نقطة في الخط
            if box.x0 - pad <= x <= box.x1 + pad and box.y0 - pad <= y <= box.y1 + pad:  # لو جوه المستطيل
                return True                      # في خبطة
    return False                                 # مفيش خبطة


def _arrow(points):                              # بتحسب مثلث رأس السهم
    tip = points[-1]                             # طرف السهم = آخر نقطة
    back = points[-2] if len(points) > 1 else (tip[0] - 1, tip[1])  # النقطة اللي قبلها (لاتجاه السهم)
    dx, dy = tip[0] - back[0], tip[1] - back[1]  # اتجاه الخط
    length = math.hypot(dx, dy) or 1.0           # طوله (ماينفعش صفر)
    ux, uy = dx / length, dy / length            # اتجاه موحّد
    base = (tip[0] - ux * 9.0, tip[1] - uy * 9.0)  # قاعدة المثلث
    nx, ny = -uy * 4.2, ux * 4.2                 # عمودي على الاتجاه (عرض السهم)
    return [tip, (base[0] + nx, base[1] + ny), (base[0] - nx, base[1] - ny)]  # 3 نقط المثلث


class Layout:                                    # كلاس بيحفظ نتيجة حساب الرسم كله
    def __init__(self, metrics_, boxes, routes, legend, fonts):  # الـ constructor
        self.metrics = metrics_                  # أماكن أجزاء النافذة
        self.boxes = boxes                       # مستطيلات الأجهزة
        self.routes = routes          # (src, dst, points, arrow)  # الخطوط ورؤوس الأسهم
        self.legend = legend          # (kind swatches, state lines)  # بيانات الـ legend
        self.fonts = fonts                       # أحجام الخطوط

    def box_at(self, px, py):                    # أي جهاز تحت النقطة دي؟
        for box in self.boxes.values():          # لكل جهاز
            if box.contains(px, py):             # لو النقطة جواه
                return box                       # نرجّعه
        return None                              # مفيش جهاز


def build_layout(width, height, net):            # الدالة الكبيرة اللي بتحسب كل مكان في الرسم
    m = metrics(width, height)                   # أماكن النافذة
    cx, cy, cw, ch = m["canvas"]                 # منطقة الرسم
    font_ui = m["font_ui"]                       # حجم خط الواجهة
    margin = clamp(round(cw * 0.030), 14, 40)    # هامش داخلي
    legend_h = clamp(round(ch * 0.100), 40, 64)  # ارتفاع الـ legend
    top = cy + legend_h + 4                      # أول y للأجهزة
    bottom = cy + ch - 6                         # آخر y للأجهزة

    tiers = _tiers(net)                          # عمود كل جهاز
    columns = _columns(net, tiers)               # الأجهزة مرتبة في أعمدة
    count = len(columns)                         # عدد الأعمدة

    # Largest node font whose boxes still fit across the canvas.
    gap = clamp(round(cw * 0.030), 22, 48)       # المسافة بين الأعمدة
    node_font = clamp(round(ch / 50), 9, 15)     # حجم خط الأجهزة المبدئي
    while True:                                  # نصغّر الخط لحد ما كله يتسع
        wrapped = {n: wrap_label(net.label(n)) for n in net.order}  # أسماء الأجهزة مقسومة لأسطر
        longest = max(len(line) for lines in wrapped.values() for line in lines)  # أطول سطر
        box_w = text_width("M" * longest, node_font) + 26  # عرض المستطيل
        if node_font <= 7 or count * box_w + (count - 1) * gap <= cw - 2 * margin:  # لو اتسع أو الخط وصل لأصغر حد
            break                                # نوقف
        node_font -= 1                           # نصغّر الخط

    step = (cw - 2 * margin - box_w) / max(1, count - 1)  # المسافة بين مراكز الأعمدة
    boxes = {}                                   # مستطيلات الأجهزة
    for index, column in enumerate(columns):     # لكل عمود
        if not column:                           # لو فاضي
            continue                             # نتخطاه
        centre_x = cx + margin + box_w / 2 + index * step  # x مركز العمود
        pitch = (bottom - top) / len(column)     # المسافة الرأسية لكل جهاز
        box_h = clamp(min(node_font * 2.6 + 8, pitch - 8), node_font * 2.0, pitch - 6)  # ارتفاع المستطيل
        for slot, node in enumerate(column):     # لكل جهاز في العمود
            centre_y = top + pitch * (slot + 0.5)  # y المركز
            boxes[node] = Box(node, net.label(node), net.kind(node), wrapped[node],
                              centre_x, centre_y, box_w, box_h)  # نعمل المستطيل

    # Same-column edges arc out into the gutter; the rest get a bow that misses
    # the boxes standing between their ends.
    gap_after = {}                               # المسافة بعد كل عمود
    for index, column in enumerate(columns):     # لكل عمود
        if not column:                           # لو فاضي
            continue                             # نتخطاه
        right = boxes[column[0]].x1              # الحافة اليمين للعمود
        nxt = next((boxes[n].x0 for col in columns[index + 1:] for n in col if n in boxes),
                   None)                         # الحافة الشمال للعمود اللي بعده
        gap_after[index] = (nxt - right) if nxt is not None else 60.0  # المسافة بينهم
    same_total = {}                              # عدد الخطوط اللي جوه نفس العمود
    for src, dst, _d, _p in net.edges:           # لكل خط
        if tiers[src] == tiers[dst]:             # لو الطرفين في نفس العمود
            same_total[tiers[src]] = same_total.get(tiers[src], 0) + 1  # نزوّد العداد

    routes = []                                  # الخطوط النهائية
    seen = {}                                    # عداد الخطوط المرسومة في كل عمود
    for src, dst, _d, _p in net.edges:           # لكل خط
        a, b = boxes[src], boxes[dst]            # مستطيل البداية والنهاية
        ta, tb = tiers[src], tiers[dst]          # عمودهم
        if tb > ta:                              # خط رايح لقدام
            p0, p3 = (a.x1, a.cy), (b.x0, b.cy)  # من حافة المصدر لحافة الوجهة
            dx = p3[0] - p0[0]                   # المسافة الأفقية
            bows = [0.0, -1.0, 1.0, -2.0, 2.0] if tb - ta > 1 else [0.0]  # انحناءات نجربها لو الخط بيعدي أعمدة
            points = []                          # نقط الخط
            for bow in bows:                     # نجرب كل انحناء
                c1 = (p0[0] + dx * 0.42, p0[1] + bow * 18)  # نقطة تحكم 1
                c2 = (p3[0] - dx * 0.42, p3[1] + bow * 18)  # نقطة تحكم 2
                points = _cubic(p0, c1, c2, p3)  # نحسب المنحنى
                blockers = [bx for bx in boxes.values()
                            if bx.id not in (src, dst) and p0[0] < bx.cx < p3[0]]  # الأجهزة اللي في الطريق
                if not _hits(points, blockers):  # لو مخبطش في حد
                    break                        # نقبل المنحنى
        elif tb == ta:                           # خط جوه نفس العمود
            k = seen.get(ta, 0)                  # رقمه في العمود
            seen[ta] = k + 1                     # نزوّد العداد
            total = max(1, same_total.get(ta, 1))  # إجمالي خطوط العمود
            reach = max(6.0, min(34.0, gap_after.get(ta, 60.0) - 5.0))  # أقصى بروز
            offset = reach * (k + 1) / (total + 1)  # بروز الخط ده
            points = _quad((a.x1, a.cy), (a.x1 + 2 * offset, (a.cy + b.cy) / 2),
                           (b.x1, b.cy))         # قوس بيطلع على اليمين
        else:                                    # خط راجع لورا
            points = _quad((a.x0, a.cy), (a.x0 - 26, (a.cy + b.cy) / 2), (b.x0, b.cy))  # قوس على الشمال
        routes.append((src, dst, points, _arrow(points)))  # نخزن الخط مع سهمه

    # Legend: device kinds on the first row, search states on the second.
    row1 = cy + legend_h * 0.32                  # y الصف الأول (أنواع الأجهزة)
    row2 = cy + legend_h * 0.74                  # y الصف التاني (حالات البحث)
    kinds, lx = [], cx + margin                  # قايمة الأنواع ومكان x
    for kind in ("internet", "dmz", "internal", "crown"):  # لكل نوع
        shaped = shape(KINDS[kind])              # الاسم العربي (بعد shape)
        kinds.append((kind, shaped, lx, row1))   # نخزنه مع مكانه
        lx += text_width(shaped, font_ui, arabic=True) + 44  # نزحزح x للي بعده
    states, lx = [], cx + margin                 # قايمة الحالات
    for name, colour in (("تم فتحه", ACCENT), ("المسار النهائي", GREEN),
                         ("طريق مسدود", RED), ("محجوب", LOCKED_CROSS)):  # الحالات الأربعة وألوانها
        shaped = shape(name)                     # الاسم بعد shape
        states.append((shaped, colour, lx, row2))  # نخزنه
        lx += text_width(shaped, font_ui, arabic=True) + 42  # نزحزح x
    legend = (kinds, states)                     # نجمعهم
    fonts = {"ui": font_ui, "node": node_font, "small": max(8, font_ui - 2)}  # أحجام الخطوط
    return Layout(m, boxes, routes, legend, fonts)  # نرجّع كائن الـ Layout


def rounded(x0, y0, x1, y1, r, steps=8):         # بتعمل مستطيل بزوايا مدوّرة
    """Flat coordinate list for a rounded rectangle, corners swept in arcs."""
    r = max(0.0, min(r, (x1 - x0) / 2.0, (y1 - y0) / 2.0))  # نصف القطر مايزيدش عن نص المستطيل
    if r <= 0.5:                                 # لو صغير جداً
        return [x0, y0, x1, y0, x1, y1, x0, y1]  # مستطيل عادي
    pts = []                                     # النقط
    for cx, cy, start in ((x1 - r, y1 - r, 0.0), (x0 + r, y1 - r, 90.0),
                          (x0 + r, y0 + r, 180.0), (x1 - r, y0 + r, 270.0)):  # مراكز الزوايا الأربعة
        for i in range(steps + 1):               # نقط كل زاوية
            a = math.radians(start + 90.0 * i / steps)  # الزاوية بالـ radian
            pts.extend((cx + r * math.cos(a), cy + r * math.sin(a)))  # نقطة على القوس
    return pts                                   # قايمة مسطحة x,y,x,y


# --------------------------------------------------------------------------
# Application state: runs a search, replays it one device per frame, tracks
# the locked devices and the cheapest attack that is left.
# --------------------------------------------------------------------------
FRAME_MS = 170          # animation speed, one device per frame  # سرعة الأنيميشن بالـ ms
NOTICE_MS = 4000                                 # مدة ظهور رسالة الإشعار
PATCH_ROWS_SHOWN = 7                             # عدد صفوف ترتيب التحصين اللي بتظهر


def search(net, key):                            # بتشغّل الخوارزمية بالاسم
    if key == "bfs":                             # لو BFS
        return bfs(net)                          # شغّلها
    if key == "dfs":                             # لو DFS
        return dfs(net, DFS_DEPTH)               # شغّلها بالعمق المحدد
    if key == "greedy":                          # لو Greedy
        return greedy(net)                       # شغّلها
    if key == "astar":                           # لو A*
        return astar(net, heuristic(net))        # شغّلها مع دالة التقدير
    return dijkstra(net)                         # غير كده Dijkstra


class Analyzer:                                  # العقل: بيشغّل البحث ويحفظ الحالة
    def __init__(self, net):                     # الـ constructor
        self.net = net                           # الشبكة
        self.base = cheapest_cost(net)           # أرخص تكلفة أصلية
        self.locked = set()                      # الأجهزة المحجوبة
        self.reference = {k: search(net, k) for k in ALGORITHMS}  # نتيجة كل خوارزمية (للجدول)
        self.paths = dfs_paths(net, DFS_DEPTH)   # كل مسارات DFS
        self.attack = {"cost": self.base, "path": None, "delta": 0.0}  # أرخص هجوم حالي
        self.patch = []                          # ترتيب التحصين
        self.reset()                             # نصفّر الحالة
        self.recompute()                         # نحسب الأرخص هجوم

    # -- lifecycle -----------------------------------------------------
    def reset(self):                             # بتصفّر حالة التشغيل
        self.key = None                          # مفيش خوارزمية شغالة
        self.result = None                       # مفيش نتيجة
        self.run_net = self.net                  # الشبكة المستخدمة
        self.frames = []                         # إطارات الأنيميشن
        self.revealed = 0                        # كام إطار اتعرض
        self.running = False                     # مش شغال
        self.done = False                        # مخلصش
        self.elapsed = 0.0                       # الزمن المنقضي
        self._t0 = 0.0                           # وقت البداية

    def run(self, key):                          # بتشغّل خوارزمية
        net = self.effective()                   # الشبكة بعد الحجب
        self.key = key                           # نحفظ اسم الخوارزمية
        self.run_net = net                       # نحفظ الشبكة
        self.result = search(net, key)           # نشغّل البحث
        self.frames = self._frames(net, self.result, key)  # نجهز إطارات الأنيميشن
        self.revealed = 0                        # لسه مفيش إطار معروض
        self.running = True                      # بدأ الشغل
        self.done = False                        # لسه مخلصش
        self.elapsed = 0.0                       # صفّر الزمن
        self._t0 = time.perf_counter()           # سجّل وقت البداية

    def step(self):                              # بتقدّم الأنيميشن إطار
        """Advance the animation by one device. True while still running."""
        if not self.running:                     # لو مش شغال
            return False                         # مفيش حاجة نعملها
        self.revealed += 1                       # نعرض إطار زيادة
        self.elapsed = time.perf_counter() - self._t0  # نحدّث الزمن
        if self.revealed >= len(self.frames):    # لو خلصت الإطارات
            self.revealed = len(self.frames)     # نثبت على الآخر
            self.running = False                 # وقف التشغيل
            self.done = True                     # خلص
            return False                         # مفيش كمان
        return True                              # لسه فيه إطارات

    def _frames(self, net, result, key):         # بتجهز الإطارات
        """The device order to replay, with the running cost at each step."""
        if key == "dfs" or not result.trace:     # لو DFS أو مفيش trace
            if key == "dfs":                     # لو DFS
                order, seen = [], set()          # ترتيب الأجهزة والمعروف منها
                for path in self.paths:          # لكل مسار
                    for node in path:            # لكل جهاز فيه
                        if node not in seen:     # لو لسه ماظهرش
                            seen.add(node)       # علّمه
                            order.append(node)   # ضيفه للترتيب
                trace = order                    # ده الـ trace
            else:                                # غير كده
                trace = list(result.path or [])  # نستخدم المسار نفسه
        else:                                    # باقي الخوارزميات
            trace = list(result.trace)           # نستخدم ترتيب الفتح الحقيقي
        frames, revealed = [], []                # الإطارات والأجهزة اللي ظهرت
        g = {net.start: 0.0}                     # التكلفة لحد كل جهاز
        hops = {net.start: 0}                    # القفزات لحد كل جهاز
        for node in trace:                       # لكل جهاز بالترتيب
            if node not in g:                    # لو ماعرفناش تكلفته
                best = None                      # أحسن تكلفة
                for prev in revealed:            # لكل جهاز ظهر قبله
                    if prev in g and (prev, node) in net.edge_cost:  # لو فيه خط منه
                        cand = g[prev] + net.cost(prev, node)  # التكلفة عن طريقه
                        if best is None or cand < best[0]:     # لو أرخص
                            best = (cand, hops.get(prev, 0) + 1)  # نحفظها
                if best:                         # لو لقينا
                    g[node], hops[node] = round(best[0], 2), best[1]  # نسجل التكلفة والقفزات
            revealed.append(node)                # نعلّمه ظهر
            frames.append({"node": node, "opened": len(revealed),
                           "cost": g.get(node, 0.0), "hops": hops.get(node, 0)})  # إطار جديد
        return frames                            # نرجّع الإطارات

    # -- locks ---------------------------------------------------------
    def effective(self):                         # الشبكة بعد حجب الأجهزة
        net = self.net                           # نبدأ بالأصلية
        for node in sorted(self.locked):         # لكل جهاز محجوب
            net = net.without(node)              # نشيله
        return net                               # نرجّع الشبكة

    def toggle_lock(self, node):                 # حجب/فك حجب جهاز
        if node in (self.net.start, self.net.target):  # البداية والهدف
            return "protected"                   # ماينفعش يتحجبوا
        if node in self.locked:                  # لو محجوب
            self.locked.discard(node)            # نفكه
            outcome = "unlocked"                 # النتيجة
        else:                                    # لو مش محجوب
            self.locked.add(node)                # نحجبه
            outcome = "locked"                   # النتيجة
        self.recompute()                         # نحسب الأرخص هجوم من جديد
        self.reset()            # the replay on screen no longer applies  # نمسح الأنيميشن القديم
        return outcome                           # نرجّع اللي حصل

    def recompute(self):                         # بتحسب أرخص هجوم بعد الحجب
        net = self.effective()                   # الشبكة بعد الحجب
        result = dijkstra(net)                   # أرخص مسار
        if result.path is None:                  # لو مفيش مسار
            self.attack = {"cost": None, "path": None, "delta": None}  # الهدف بقى مقفول
        else:                                    # لو فيه مسار
            cost = result.cost(net)              # تكلفته
            self.attack = {"cost": cost, "path": result.path,
                           "delta": round(cost - self.base, 2)}  # نحفظ التكلفة والفرق
        self.patch = patch_rows(net)[1]          # نحدّث ترتيب التحصين

    def clear_locks(self):                       # بتفك كل الحجب
        self.locked.clear()                      # نفضّي المجموعة
        self.recompute()                         # نحسب من جديد

    # -- what the window shows -----------------------------------------
    def live(self):                              # أرقام العدادات أثناء التشغيل
        if not self.frames:                      # لو مفيش إطارات
            return {"opened": 0, "cost": 0.0, "hops": 0, "dead": 0}  # كله صفر
        shown = self.frames[:max(1, self.revealed)]  # الإطارات اللي ظهرت
        dead = set(self.result.dead_end_nodes) if self.result else set()  # الأجهزة المسدودة
        last = shown[-1]                         # آخر إطار
        return {"opened": last["opened"], "cost": last["cost"], "hops": last["hops"],
                "dead": len([n for n in (f["node"] for f in shown) if n in dead])}  # الأرقام الحالية

    def counter_rows(self):                      # صفوف كارت "العدادات"
        if not self.done or not self.result:     # لو لسه شغال
            live = self.live()                   # أرقام لحظية
            return [("الأجهزة المفتوحة", str(live["opened"]), INK, 0),
                    ("التكلفة الحالية", "%.2f" % live["cost"], INK, 0),
                    ("عدد الخطوات", str(live["hops"]), INK, 0),
                    ("الطرق المسدودة", str(live["dead"]), GOLD, 0),
                    ("الزمن المنقضي", "%.2fs" % self.elapsed, MUTED, 0)]  # (اسم، قيمة، لون، تعديل حجم)
        cost = self.result.cost(self.run_net)    # التكلفة النهائية
        hops = self.result.hops                  # القفزات النهائية
        opened = len(self.frames) if self.frames else self.result.expanded  # عدد المفتوح
        return [("الأجهزة المفتوحة", str(opened), INK, 0),
                ("التكلفة الحالية", "—" if cost is None else "%.2f" % cost, INK, 0),
                ("عدد الخطوات", "—" if hops is None else str(hops), INK, 0),
                ("الطرق المسدودة", str(self.result.dead_ends), GOLD, 0),
                ("الزمن المنقضي", "%.2fs" % self.elapsed, MUTED, 0)]  # الأرقام النهائية

    def result_rows(self):                       # صفوف كارت "النتائج"
        rows = []                                # الصفوف
        for key, (label_ar, label_en) in ALGORITHMS.items():  # لكل خوارزمية
            res = self.reference[key]            # نتيجتها المرجعية
            cost = res.cost(self.net)            # تكلفتها
            hops = res.hops                      # قفزاتها
            if key == "dfs":                     # DFS ليه صيغة خاصة
                value = "%s · %.1f · %s · %d paths" % (label_en, cost, hops, len(self.paths))  # مع عدد المسارات
            else:                                # الباقي
                value = "%s · %.1f · %s" % (label_en, cost, hops)  # الاسم · التكلفة · القفزات
            rows.append((label_ar, value, INK if key != "dijkstra" else MUTED, 0))  # Dijkstra بلون أهدى
        return rows                              # نرجّع الصفوف

    def attack_rows(self):                       # صفوف كارت "أرخص هجوم"
        cost, delta = self.attack["cost"], self.attack["delta"]  # التكلفة والفرق
        if cost is None:                         # لو الهدف بقى مقفول
            rows = [("التكلفة الأساسية", "%.1f" % self.base, INK, 0),
                    ("بعد الحجب", "غير قابل للوصول", RED, 0),
                    ("الفرق", "—", RED, 0)]      # رسالة إن الهدف مش قابل للوصول
        else:                                    # لو لسه فيه طريق
            rows = [("التكلفة الأساسية", "%.1f" % self.base, INK, 0),
                    ("بعد الحجب", "%.1f" % cost, INK, 0),
                    ("الفرق", "%+.1f" % delta, GREEN if delta > 0 else MUTED, 0)]  # الفرق بإشارة
        path = self.attack["path"] or []         # المسار
        text = " → ".join(path) if path else "—" # نصه
        rows.append(("المسار", text, MUTED, -2 if len(text) <= 40 else -3))  # صف المسار بخط أصغر
        if self.locked:                          # لو فيه محجوب
            names = [self.net.label(n) for n in sorted(self.locked)]  # أسماؤهم
            text = " + ".join(names)             # نربطهم
            rows.append(("المحجوب", text, GOLD, -2 if len(text) <= 40 else -3))  # صف المحجوبين
        return rows                              # نرجّع الصفوف

    def patch_rows(self):                        # صفوف كارت "ترتيب التحصين"
        rows = []                                # الصفوف
        for label, delta in self.patch[:PATCH_ROWS_SHOWN]:  # أول 7 بس
            if delta is None:                    # لو الحجب بيقفل الهدف خالص
                continue                         # نتخطاه
            text = "∞" if delta == float("inf") else "%+.1f" % delta  # الفرق كنص
            rows.append((label, text, GREEN if delta and delta > 0 else MUTED, 0))  # أخضر لو فيه فايدة
        return rows                              # نرجّع الصفوف

    def status_ar(self):                         # حالة بالعربي لشريط الحالة
        if self.running:                         # لو شغال
            return "جارٍ التشغيل"                 # يعني: بيشتغل
        return "انتهى" if self.done and self.result else "جاهز"  # انتهى أو جاهز

    def status_en(self):                         # حالة بالإنجليزي
        bits = []                                # الأجزاء
        if self.key:                             # لو فيه خوارزمية
            bits.append(ALGORITHMS[self.key][1]) # اسمها
        bits.append("%d devices · %d edges" % (len(self.net), len(self.net.edges)))  # عدد الأجهزة والخطوط
        if self.locked:                          # لو فيه محجوب
            bits.append("%d locked" % len(self.locked))  # عددهم
        return "  ·  ".join(bits)                # نربط الأجزاء



# --------------------------------------------------------------------------
# The window.
# --------------------------------------------------------------------------
CARD_SPEC = (("counters", "counter_rows", "العدادات"),
             ("results", "result_rows", "النتائج"),
             ("attack", "attack_rows", "أرخص هجوم"),
             ("patch", "patch_rows", "ترتيب التحصين"))  # الكروت: (اسم، اسم دالة الصفوف، العنوان)
BACKDROP_BANDS = 40                              # عدد شرائط تدرج الخلفية
GRID_STEP = 30                                   # المسافة بين خطوط الشبكة


def pick_family(root):                           # بتختار خط موجود على الجهاز
    families = set(tkfont.families(root))        # كل الخطوط المتاحة
    for name in ("Segoe UI", "Tahoma", "DejaVu Sans", "Arial", "Helvetica"):  # بالأفضلية
        if name in families:                     # لو موجود
            return name                          # نستخدمه
    return "TkDefaultFont"                       # الخط الافتراضي


def card_head(font_ui):                          # ارتفاع عنوان الكارت
    return font_ui * 2.1 + 10                    # معادلة بالنسبة لحجم الخط


def card_row(font_ui):                           # ارتفاع صف في الكارت
    return font_ui * 1.62                        # معادلة بالنسبة لحجم الخط


class Card:                                      # كلاس الكارت (لوحة بعنوان وصفوف)
    """A titled panel: accent mark, title, then value-big / label-small rows."""

    def __init__(self, parent, title, family, font_ui):  # الـ constructor
        self.frame = tk.Frame(parent, bg=PANEL, bd=0, highlightthickness=1,
                              highlightbackground=BORDER, highlightcolor=BORDER)  # إطار الكارت بحدود
        self.family, self.font_ui = family, font_ui  # الخط وحجمه
        self.width = self.height = 0             # الأبعاد (بتتحدد بعدين)
        head = card_head(font_ui)                # ارتفاع العنوان
        holder = tk.Frame(self.frame, bg=PANEL, height=head)  # إطار العنوان
        holder.pack(fill="x")                    # يملى العرض
        holder.pack_propagate(False)             # ثبّت الارتفاع
        tk.Frame(holder, bg=ACCENT, width=3, height=max(8, head - 18)).place(
            relx=1.0, x=-6, y=9, anchor="ne")    # شريط سماوي صغير على اليمين
        tk.Label(holder, text=shape(title), bg=PANEL, fg=INK_DIM, anchor="e",
                 font=(family, -max(9, font_ui - 1), "bold")).pack(
            fill="both", expand=True, padx=(10, 16), pady=(6, 2))  # عنوان الكارت (بيعدي على shape)
        tk.Frame(self.frame, bg=BORDER_SOFT, height=1).pack(fill="x", padx=10)  # خط فاصل
        self.body = tk.Frame(self.frame, bg=PANEL)  # جسم الكارت
        self.body.pack(fill="both", expand=True, padx=12, pady=(1, 1))  # يملى الباقي
        self.rows = []                           # الصفوف
        self._signature = None                   # بصمة الصفوف (عشان نعرف نعيد بنائها ولا لأ)
        self._fonts = {}                         # كاش للخطوط

    def measure(self, text, size, bold=False):   # بتقيس عرض نص بالبكسل الحقيقي
        key = (int(size), bool(bold))            # مفتاح الكاش
        if key not in self._fonts:               # لو الخط مش متعمل
            self._fonts[key] = tkfont.Font(family=self.family, size=-abs(int(size)),
                                           weight="bold" if bold else "normal")  # نعمله
        return self._fonts[key].measure(text)    # نقيس

    def value_size(self, label, value, delta):   # بتختار أكبر حجم للقيمة يتسع
        """Largest value size that still leaves the label its own room."""
        base = self.font_ui + delta + 2          # الحجم المبدئي
        label_w = self.measure(shape(label), max(9, self.font_ui - 2))  # عرض العنوان الصغير
        avail = max(70, self.width - 24 - label_w - 10)  # المساحة المتاحة للقيمة
        size = base                              # نبدأ بالحجم المبدئي
        while size > 8 and self.measure(value, size, True) > avail:  # لو مش واسع
            size -= 1                            # نصغّر
        return size                              # نرجّع الحجم

    def capacity(self):                          # كام صف يتسع في الكارت
        if self.height <= 1:                     # لو لسه مش محسوب
            return max(1, len(self.rows))        # كل الصفوف
        return max(1, int((self.height - card_head(self.font_ui) - 3) // card_row(self.font_ui)))  # الارتفاع المتاح ÷ ارتفاع الصف

    def update(self, rows):                      # بتحدّث محتوى الكارت
        signature = tuple(r[3] for r in rows)    # بصمة = أحجام الصفوف
        if signature != self._signature:         # لو اتغيرت
            for row in self.rows:                # نمسح القديم
                row[0].destroy()                 # نمسح الـ widget
            self.rows = []                       # نفضّي القايمة
            for _label, _value, _colour, delta in rows:  # لكل صف جديد
                row = tk.Frame(self.body, bg=PANEL, height=card_row(self.font_ui))  # إطار الصف
                row.pack_propagate(False)        # ثبّت الارتفاع
                value = tk.Label(row, text="", bg=PANEL, fg=INK, anchor="w",
                                 font=(self.family, -(self.font_ui + delta + 2), "bold"))  # القيمة (كبيرة على الشمال)
                label = tk.Label(row, text="", bg=PANEL, fg=MUTED, anchor="e",
                                 font=(self.family, -max(9, self.font_ui - 2)))  # العنوان (صغير على اليمين)
                value.pack(side="left", padx=(0, 6))   # القيمة شمال
                label.pack(side="right", padx=(6, 0))  # العنوان يمين
                row.pack(fill="x")               # الصف يملى العرض
                self.rows.append((row, label, value))  # نخزنه
            self._signature = signature          # نحفظ البصمة
        shown = min(len(rows), self.capacity())  # عدد الصفوف اللي تتعرض
        for index in range(shown, len(self.rows)):  # الصفوف الزيادة
            self.rows[index][0].pack_forget()    # نخبيها
        for index, (label_text, value_text, colour, delta) in enumerate(rows):  # لكل صف
            if index >= shown:                   # لو زيادة عن السعة
                break                            # نوقف
            row, label, value = self.rows[index] # widgets الصف
            value.configure(text=value_text, fg=colour,
                            font=(self.family, -self.value_size(label_text, value_text, delta),
                                  "bold"))       # نحدّث القيمة بلونها وحجمها
            label.configure(text=shape(label_text), fg=MUTED)  # نحدّث العنوان


class App:                                       # كلاس التطبيق الرئيسي
    def __init__(self, net, size=None, start_algorithm=None):  # الـ constructor
        self.net = net                           # الشبكة
        self.analyzer = Analyzer(net)            # العقل
        self.root = tk.Tk()                      # النافذة الرئيسية
        self.family = pick_family(self.root)     # الخط
        self.root.configure(bg=BG)               # لون الخلفية
        self.root.title("AttackPath Analyzer  |  محلل مسارات الهجوم")  # عنوان النافذة
        self.notice = ""                         # رسالة الإشعار
        self.pending = None                      # مؤقت تغيير الحجم
        self.animation = None                    # مؤقت الأنيميشن
        self.hover = None                        # الزر اللي الماوس عليه
        self._fonts = {}                         # كاش الخطوط

        width, height = size or self._default_size()  # الحجم المطلوب أو الافتراضي
        self.root.geometry("%dx%d" % (width, height))  # نحدد حجم النافذة
        self.root.minsize(1040, 660)             # أصغر حجم مسموح

        self.canvas = tk.Canvas(self.root, bg=CANVAS_BOTTOM, highlightthickness=0, bd=0)  # لوحة الرسم
        self.panel = tk.Frame(self.root, bg=BG, bd=0, highlightthickness=0)  # اللوحة الجانبية

        self.status_rule = tk.Frame(self.root, bg=BORDER_SOFT, bd=0, height=1)  # خط فوق شريط الحالة
        self.status = tk.Frame(self.root, bg=STATUS, bd=0, highlightthickness=0)  # شريط الحالة
        self.dot = tk.Label(self.status, text="\u25cf", bg=STATUS, fg=MUTED,
                            font=(self.family, -9))  # النقطة الملونة
        self.status_left = tk.Label(self.status, text="", bg=STATUS, fg=MUTED,
                                    font=(self.family, -11), anchor="w")  # نص الحالة الإنجليزي
        self.status_right = tk.Label(self.status, text="", bg=STATUS, fg=MUTED,
                                     font=(self.family, -11), anchor="e")  # نص الحالة العربي
        self.dot.pack(side="left", padx=(12, 7)) # النقطة شمال
        self.status_left.pack(side="left", padx=(0, 12))  # النص الإنجليزي جنبها
        self.status_right.pack(side="right", padx=12)     # النص العربي يمين

        self.toolbar = tk.Frame(self.root, bg=TOOLBAR, bd=0, highlightthickness=0)  # شريط الأدوات
        self.toolbar_rule = tk.Frame(self.toolbar, bg=BORDER, bd=0, height=1)       # خط تحته
        self.toolbar_accent = tk.Frame(self.toolbar, bg=ACCENT, bd=0, height=2)     # خط سماوي صغير
        self.title = tk.Label(self.toolbar, text=shape("محلل مسارات الهجوم"), bg=TOOLBAR,
                              fg=INK, font=(self.family, -22, "bold"), anchor="e")  # عنوان التطبيق
        self.buttons = {}                        # الأزرار
        for key in BUTTONS + ["reset"]:          # لكل زر (الخوارزميات + إعادة ضبط)
            label_ar = ALGORITHMS[key][0] if key in ALGORITHMS else "إعادة ضبط"  # الاسم العربي
            label_en = ALGORITHMS[key][1] if key in ALGORITHMS else "Reset"      # الاسم الإنجليزي
            button = tk.Button(self.toolbar, text="%s\n%s" % (shape(label_ar), label_en),
                               font=(self.family, -12), justify="center", relief="flat",
                               bd=0, highlightthickness=0, padx=0, pady=0, takefocus=0,
                               bg=PANEL_RAISED, fg=INK_DIM, activebackground=ACCENT,
                               activeforeground=ON_ACCENT, cursor="hand2",
                               command=lambda k=key: self.on_button(k))  # الزر بالعربي فوق والإنجليزي تحت
            button.bind("<Enter>", lambda _e, k=key: self.set_hover(k, True))   # الماوس دخل
            button.bind("<Leave>", lambda _e, k=key: self.set_hover(k, False))  # الماوس خرج
            self.buttons[key] = button           # نخزن الزر

        self.cards = {}                          # الكروت
        for name, _key, title in CARD_SPEC:      # لكل كارت
            self.cards[name] = Card(self.panel, title, self.family,
                                    metrics(width, height)["font_ui"])  # نعمله

        self.canvas.bind("<Button-1>", self.on_click)    # ضغطة الماوس
        self.canvas.bind("<Motion>", self.on_motion)     # حركة الماوس
        self.root.bind("<Configure>", self.on_configure) # تغيير حجم النافذة
        self.root.bind("<Escape>", lambda _e: self.on_button("reset"))  # Esc = إعادة ضبط
        self.root.bind("<F5>", lambda _e: self.on_button("reset"))      # F5 = إعادة ضبط

        self.width, self.height = width, height  # نحفظ الحجم
        self.relayout(width, height)             # نرتب الأماكن
        self.refresh()                           # نرسم
        self.root.after(60, self.refresh)      # repaint once the canvas is mapped  # نرسم تاني بعد شوية
        if start_algorithm:                      # لو اتحددت خوارزمية في الـ terminal
            self.root.after(400, lambda: self.on_button(start_algorithm))  # نشغّلها

    # -- layout --------------------------------------------------------
    def _default_size(self):                     # الحجم الافتراضي حسب الشاشة
        width = max(1040, min(1680, int(self.root.winfo_screenwidth() * 0.86)))   # 86% من عرض الشاشة
        height = max(660, min(980, int(self.root.winfo_screenheight() * 0.84)))   # 84% من ارتفاعها
        return width, height                     # نرجّعهم

    def relayout(self, width, height):           # بترتب كل العناصر في أماكنها
        self.width, self.height = width, height  # نحفظ الحجم
        m = metrics(width, height)               # الأماكن
        font_ui = m["font_ui"]                   # حجم الخط
        self.layout = build_layout(width, height, self.net)  # نحسب الرسم

        tx0, ty0, tw, th = m["toolbar"]          # مكان شريط الأدوات
        self.toolbar.place(x=tx0, y=ty0, width=tw, height=th)  # نحطه
        self.toolbar_rule.place(x=0, y=th - 1, width=tw, height=1)  # الخط السفلي
        self.toolbar_accent.place(x=tw - 116, y=th - 3, width=100, height=2)  # الخط السماوي
        self.title.place(x=tw - 300, y=0, width=284, height=th)  # العنوان على اليمين
        bx = tx0 + 14                            # x أول زر
        for key in BUTTONS + ["reset"]:          # لكل زر
            label_ar = ALGORITHMS[key][0] if key in ALGORITHMS else "إعادة ضبط"  # عربي
            label_en = ALGORITHMS[key][1] if key in ALGORITHMS else "Reset"      # إنجليزي
            bw = max(text_width(shape(label_ar), font_ui, arabic=True),
                     text_width(label_en, font_ui)) + 28  # عرض الزر
            self.buttons[key].place(x=bx, y=ty0 + 8, width=bw, height=th - 16)  # نحطه
            bx += bw + 8                         # مكان الزر اللي بعده

        cx, cy, cw, ch = m["canvas"]             # مكان الرسم
        self.canvas.place(x=cx, y=cy, width=cw, height=ch)  # نحطه

        px, py, pw, ph = m["panel"]              # مكان اللوحة الجانبية
        self.panel.place(x=px, y=py, width=pw, height=ph)   # نحطها

        sx, sy, sw, sh = m["status"]             # مكان شريط الحالة
        self.status_rule.place(x=sx, y=sy - 1, width=sw, height=1)  # الخط فوقه
        self.status.place(x=sx, y=sy, width=sw, height=sh)          # الشريط

        self.place_cards(font_ui)                # نرتب الكروت
        self.status_left.configure(font=(self.family, -max(9, font_ui - 1)))   # خط الحالة
        self.status_right.configure(font=(self.family, -max(9, font_ui - 1)))  # خط الحالة

    def place_cards(self, font_ui):              # بترصّ الكروت الأربعة فوق بعض
        """Stack the four cards, each tall enough for the rows it holds."""
        px, py, pw, ph = metrics(self.width, self.height)["panel"]  # مكان اللوحة
        counts = {name: len(getattr(self.analyzer, key)()) for name, key, _t in CARD_SPEC}  # عدد صفوف كل كارت
        gap, row, head = 6, card_row(font_ui), card_head(font_ui)  # المسافة وارتفاع الصف والعنوان

        def natural(n):                          # الارتفاع الطبيعي لكارت فيه n صف
            return head + max(1, n) * row + 6    # عنوان + صفوف + هامش

        heights = {k: natural(counts[k]) for k in ("counters", "results", "attack")}  # ارتفاعات أول 3 كروت
        patch_h = ph - sum(heights.values()) - 3 * gap  # الباقي لكارت التحصين
        if patch_h < natural(3):                 # لو مش كفاية
            deficit = natural(3) - patch_h       # العجز
            for name in ("counters", "results", "attack"):  # ناخد من الكروت التانية
                take = min(deficit, heights[name] - natural(2))  # نقدر ناخد كام
                if take > 0:                     # لو فيه
                    heights[name] -= take        # ننقص
                    deficit -= take              # العجز يقل
            patch_h = ph - sum(heights.values()) - 3 * gap  # نحسب تاني
        heights["patch"] = max(60.0, patch_h)    # كارت التحصين مايقلش عن 60

        y = py                                   # بداية y
        for name, _key, _title in CARD_SPEC:     # لكل كارت
            card = self.cards[name]              # الكارت
            card.font_ui = font_ui               # حجم الخط
            card.width, card.height = pw, heights[name]  # أبعاده
            card.frame.place(x=0, y=y - py, width=pw, height=heights[name])  # نحطه
            y += heights[name] + gap             # مكان الكارت اللي بعده

    def on_configure(self, event):               # بتتنادى لما النافذة تتغير
        if event.widget is not self.root:        # لو الحدث مش للنافذة نفسها
            return                               # نتجاهله
        if event.width == self.width and event.height == self.height:  # لو الحجم ماتغيرش
            return                               # نتجاهله
        if self.pending:                         # لو فيه مؤقت قديم
            self.root.after_cancel(self.pending) # نلغيه
        self.pending = self.root.after(120, self.apply_resize)  # نستنى 120ms ونطبّق (عشان مانعيدش كتير)

    def apply_resize(self):                      # بتطبّق تغيير الحجم
        self.pending = None                      # نصفّر المؤقت
        self.relayout(self.root.winfo_width(), self.root.winfo_height())  # نرتب بالحجم الجديد
        self.refresh()                           # نرسم

    # -- painting ------------------------------------------------------
    def font(self, size, bold=False):            # بتجيب خط من الكاش
        key = (int(size), bool(bold))            # المفتاح
        if key not in self._fonts:               # لو مش موجود
            self._fonts[key] = tkfont.Font(family=self.family, size=-abs(int(size)),
                                           weight="bold" if bold else "normal")  # نعمله
        return self._fonts[key]                  # نرجّعه

    def paint_backdrop(self):                    # بترسم الخلفية
        """Soft vertical gradient, faint grid, hairline frame."""
        c = self.canvas                          # اللوحة
        w, h = c.winfo_width(), c.winfo_height() # أبعادها
        if w <= 1 or h <= 1:                     # لو لسه مش ظاهرة
            return                               # نخرج
        band = max(1, int(round(h / BACKDROP_BANDS)))  # ارتفاع كل شريط
        for y in range(0, h, band):              # لكل شريط
            c.create_rectangle(0, y, w, min(h, y + band + 1), outline="",
                               fill=blend(CANVAS_TOP, CANVAS_BOTTOM, y / max(1, h - 1)))  # نرسمه بلون متدرج
        for x in range(GRID_STEP, w, GRID_STEP): # خطوط رأسية
            c.create_line(x, 0, x, h, fill=GRID) # نرسمها
        for y in range(GRID_STEP, h, GRID_STEP): # خطوط أفقية
            c.create_line(0, y, w, y, fill=GRID) # نرسمها
        c.create_rectangle(0.5, 0.5, w - 0.5, h - 0.5, outline=BORDER_SOFT)  # إطار رفيع

    def paint_scene(self):                       # بترسم الرسم البياني كله
        c = self.canvas                          # اللوحة
        lay = self.layout                        # الـ layout
        fonts = lay.fonts                        # الخطوط
        cx, cy, cw, ch = lay.metrics["canvas"]   # مكان اللوحة
        ox, oy = cx, cy                          # الإزاحة (عشان الإحداثيات نسبية للوحة)
        state = self.analyzer                    # العقل
        result = state.result                    # نتيجة البحث
        trace = [f["node"] for f in state.frames[:state.revealed]]  # الأجهزة المفتوحة لحد دلوقتي
        done = state.done and result is not None # هل خلص؟
        path = list(result.path or []) if done else []  # المسار النهائي (لو خلص)
        dead_all = set(result.dead_end_nodes) if result else set()  # كل المسدود
        dead = dead_all if done else set(trace) & dead_all  # المسدود اللي ظهر
        active = trace[-1] if (state.running and trace) else None  # الجهاز اللي بيتفتح حالياً
        alt = list(state.attack["path"] or []) if (state.locked and state.attack["path"]) else []  # المسار البديل بعد الحجب
        locked = set(state.locked)               # المحجوبين

        # legend
        kinds, states = lay.legend               # بيانات الـ legend
        for kind, shaped, lx, ly in kinds:       # لكل نوع جهاز
            c.create_polygon(*rounded(lx - ox, ly - oy - 7, lx - ox + 15, ly - oy + 7, 3),
                             fill=PANEL, outline=KIND_COLOUR[kind], width=1.4)  # مربع صغير بلون النوع
            c.create_text(lx - ox + 21, ly - oy, text=shaped, fill=INK, anchor="w",
                          font=self.font(fonts["ui"]))  # اسم النوع
        for shaped, colour, lx, ly in states:    # لكل حالة
            c.create_line(lx - ox, ly - oy, lx - ox + 17, ly - oy, fill=colour, width=3.4,
                          capstyle="round")      # خط صغير بلون الحالة
            c.create_text(lx - ox + 23, ly - oy, text=shaped, fill=MUTED, anchor="w",
                          font=self.font(fonts["ui"]))  # اسم الحالة

        path_pairs = set(zip(path, path[1:]))    # أزواج المسار النهائي
        alt_pairs = set(zip(alt, alt[1:]))       # أزواج المسار البديل

        def draw_route(route, colour, width):    # بترسم خط واحد
            _src, _dst, points, arrow = route    # بياناته
            flat = [v - (ox if i % 2 == 0 else oy) for pt in points
                    for i, v in enumerate(pt)]   # نسطّح النقط ونطرح الإزاحة
            c.create_line(*flat, fill=colour, width=width, capstyle="round",
                          joinstyle="round")     # نرسم الخط
            flat = [v - (ox if i % 2 == 0 else oy) for pt in arrow
                    for i, v in enumerate(pt)]   # نقط السهم
            c.create_polygon(*flat, fill=colour, outline=colour)  # نرسم رأس السهم

        for route in lay.routes:                 # الخطوط العادية الأول
            if (route[0], route[1]) not in path_pairs | alt_pairs:  # اللي مش في مسار
                draw_route(route, EDGE, 1.3)     # رفيعة وبلون هادي
        for route in lay.routes:                 # بعدين البديل
            if (route[0], route[1]) in alt_pairs:  # لو في المسار البديل
                draw_route(route, GOLD, 3.4)     # دهبي
        for route in lay.routes:                 # وآخر حاجة النهائي
            if (route[0], route[1]) in path_pairs:  # لو في المسار النهائي
                draw_route(route, GREEN, 4.0)    # أخضر وسميك

        order = {node: i + 1 for i, node in enumerate(trace)}  # رقم ترتيب فتح كل جهاز
        node_font, small = fonts["node"], fonts["small"]       # أحجام الخطوط
        for box in lay.boxes.values():           # لكل جهاز
            fill, border, width = PANEL, blend(KIND_COLOUR[box.kind], PANEL, 0.8), 1.5  # الشكل الافتراضي
            if box.id in locked:                 # لو محجوب
                fill, border = LOCKED_FILL, RED  # ألوان المحجوب
            if box.id in dead:                   # لو طريق مسدود
                border, width = RED, 2.4         # إطار أحمر
            if box.id in trace:                  # لو اتفتح
                border, width = ACCENT, 2.2      # إطار سماوي
            if box.id in path:                   # لو في المسار النهائي
                border, width = GREEN, 3.2       # إطار أخضر
            if box.id == active:                 # لو هو الحالي
                width = 4.0                      # إطار أسمك
                fill = blend(ACCENT, fill, 0.16) # وخلفية منوّرة شوية
            c.create_polygon(*rounded(box.x0 - ox, box.y0 - oy, box.x1 - ox, box.y1 - oy, 10),
                             fill=fill, outline=border, width=width, joinstyle="round")  # المستطيل المدوّر
            strip_w = max(3.0, node_font * 0.30) # عرض الشريط الملون
            if box.id not in locked:      # the kind keeps its own hue on a left strip  # لو مش محجوب
                c.create_polygon(*rounded(box.x0 - ox + 3, box.y0 - oy + 5,
                                          box.x0 - ox + 3 + strip_w, box.y1 - oy - 5, 2),
                                 fill=KIND_COLOUR[box.kind], outline="")  # شريط بلون نوع الجهاز
            if box.id in locked:                 # لو محجوب
                c.create_line(box.x0 - ox + 9, box.y0 - oy + 9, box.x1 - ox - 9,
                              box.y1 - oy - 9, fill=LOCKED_CROSS, width=2.6)  # خط قُطري
                c.create_line(box.x0 - ox + 9, box.y1 - oy - 9, box.x1 - ox - 9,
                              box.y0 - oy + 9, fill=LOCKED_CROSS, width=2.6)  # قُطري تاني = علامة X
            ink = LOCKED_TEXT if box.id in locked else INK  # لون النص
            line_h = node_font * 1.22            # ارتفاع السطر
            first = box.cy - (len(box.lines) - 1) * line_h / 2  # y أول سطر
            for i, line in enumerate(box.lines): # لكل سطر في اسم الجهاز
                c.create_text(box.cx - ox, first + i * line_h - oy, text=line, fill=ink,
                              anchor="c", font=self.font(node_font))  # نكتبه في النص
            if box.id in dead and box.id not in locked:  # لو مسدود
                c.create_line(box.x1 - ox - 15, box.y0 - oy + 6, box.x1 - ox - 5,
                              box.y0 - oy + 16, fill=RED, width=2.2)  # علامة X حمرا (خط 1)
                c.create_line(box.x1 - ox - 15, box.y0 - oy + 16, box.x1 - ox - 5,
                              box.y0 - oy + 6, fill=RED, width=2.2)   # خط 2
            if box.id in order and box.id not in locked:  # لو اتفتح
                r = max(6.0, small * 0.60)       # نصف قطر الدايرة
                bx, by = box.x0 - ox + 5 + strip_w + r, box.y0 - oy + r + 4  # مكانها
                c.create_oval(bx - r, by - r, bx + r, by + r, fill=ACCENT,
                              outline=BG, width=1.2)  # دايرة سماوي
                c.create_text(bx, by, text=str(order[box.id]), fill=ON_ACCENT,
                              font=self.font(max(8, int(r * 1.6)), True))  # رقم ترتيب الفتح جواها

    # -- refresh -------------------------------------------------------
    def refresh(self):                           # بتعيد رسم كل حاجة
        state = self.analyzer                    # العقل
        counts = tuple(len(getattr(state, key)()) for _n, key, _t in CARD_SPEC)  # عدد صفوف الكروت
        if counts != getattr(self, "_counts", None):  # لو اتغير
            self._counts = counts                # نحفظه
            self.place_cards(metrics(self.width, self.height)["font_ui"])  # نعيد رص الكروت
        self.canvas.delete("all")                # نمسح اللوحة
        self.paint_backdrop()                    # نرسم الخلفية
        self.paint_scene()                       # نرسم الرسم
        for name, key, _title in CARD_SPEC:      # لكل كارت
            self.cards[name].update(getattr(state, key)())  # نحدّثه
        if self.notice:                          # لو فيه إشعار
            self.status_left.configure(text=self.notice, fg=ACCENT)  # نعرضه
        else:                                    # غير كده
            self.status_left.configure(text=state.status_en(), fg=MUTED)  # الحالة العادية
        self.status_right.configure(text=shape(state.status_ar()))  # الحالة بالعربي
        self.dot.configure(fg=ACCENT if state.running else (GREEN if state.done else MUTED))  # لون النقطة
        self.paint_buttons()                     # نلوّن الأزرار

    def set_hover(self, key, entered):           # بتحدد الزر اللي الماوس عليه
        self.hover = key if entered else (None if self.hover == key else self.hover)  # نحفظه أو نمسحه
        self.paint_buttons()                     # نلوّن الأزرار

    def paint_buttons(self):                     # بتلوّن الأزرار حسب حالتها
        active = self.analyzer.key if self.analyzer.running else None  # الزر الشغال
        for key, button in self.buttons.items(): # لكل زر
            if key == active:                    # لو شغال
                button.configure(bg=ACCENT, fg=ON_ACCENT,
                                 activebackground=blend("#FFFFFF", ACCENT, 0.2),
                                 activeforeground=ON_ACCENT)  # سماوي
            elif key == self.hover:              # لو الماوس عليه
                button.configure(bg=blend(ACCENT, PANEL_RAISED, 0.22), fg=INK,
                                 activebackground=blend(ACCENT, PANEL_RAISED, 0.35),
                                 activeforeground=INK)  # منوّر شوية
            else:                                # عادي
                button.configure(bg=PANEL_RAISED, fg=INK_DIM,
                                 activebackground=blend(ACCENT, PANEL_RAISED, 0.35),
                                 activeforeground=INK)  # اللون العادي

    # -- interaction ---------------------------------------------------
    def on_button(self, key):                    # لما زر يتضغط
        self.notice = ""                         # نمسح الإشعار
        self.stop_animation()                    # نوقف أي أنيميشن
        if key == "reset":                       # لو إعادة ضبط
            self.analyzer.reset()                # نصفّر الحالة
            self.analyzer.clear_locks()          # نفك الحجب
            self.refresh()                       # نرسم
            return                               # نخرج
        self.analyzer.run(key)                   # نشغّل الخوارزمية
        self.refresh()                           # نرسم
        self.animation = self.root.after(FRAME_MS, self.tick)  # نبدأ الأنيميشن

    def tick(self):                              # إطار أنيميشن واحد
        self.animation = None                    # نصفّر المؤقت
        if not self.analyzer.running:            # لو وقف
            self.refresh()                       # نرسم
            return                               # نخرج
        alive = self.analyzer.step()             # نقدّم إطار
        self.refresh()                           # نرسم
        if alive:                                # لو لسه فيه إطارات
            self.animation = self.root.after(FRAME_MS, self.tick)  # نجدول الإطار اللي بعده

    def stop_animation(self):                    # بتوقف الأنيميشن
        if self.animation:                       # لو فيه مؤقت
            self.root.after_cancel(self.animation)  # نلغيه
            self.animation = None                # نصفّره

    def device_at(self, x, y):                   # أي جهاز تحت الماوس؟
        box = self.layout.box_at(x + self.layout.metrics["canvas"][0],
                                 y + self.layout.metrics["canvas"][1])  # نحوّل لإحداثيات النافذة ونسأل
        return box.id if box else None           # id الجهاز أو None

    def on_click(self, event):                   # لما تضغط على اللوحة
        device = self.device_at(event.x, event.y)  # الجهاز اللي ضغطت عليه
        if not device:                           # لو ضغطت على فاضي
            return                               # نخرج
        outcome = self.analyzer.toggle_lock(device)  # نحجب/نفك الحجب
        label = self.net.label(device)           # اسمه
        if outcome == "protected":               # بداية أو هدف
            self.notice = "%s is the start or the target and cannot be locked" % label  # رسالة
        elif outcome == "locked":                # اتحجب
            self.notice = "Locked %s" % label    # رسالة
        else:                                    # اتفك
            self.notice = "Unlocked %s" % label  # رسالة
        self.refresh()                           # نرسم
        self.root.after(NOTICE_MS, self.clear_notice)  # نمسح الرسالة بعد 4 ثواني

    def clear_notice(self):                      # بتمسح الإشعار
        self.notice = ""                         # نفضّيه
        self.refresh()                           # نرسم

    def on_motion(self, event):                  # لما الماوس يتحرك على اللوحة
        self.canvas.configure(cursor="hand2" if self.device_at(event.x, event.y) else "")  # إيد لو على جهاز

    def run(self):                               # بتشغّل التطبيق
        self.root.mainloop()                     # حلقة الأحداث


def main(argv=None):                             # نقطة الدخول
    parser = argparse.ArgumentParser(description="AttackPath Analyzer")  # قارئ الـ options
    parser.add_argument("--size", default=None, help="window size, e.g. 1366x768")  # option الحجم
    parser.add_argument("--algorithm", default=None,
                        choices=list(ALGORITHMS) + ["reset"])  # option الخوارزمية
    args = parser.parse_args(argv)               # نقرأ الـ options

    if sys.platform == "win32":                    # crisp text on scaled displays  # لو ويندوز
        try:                                     # نجرب
            import ctypes                        # مكتبة النظام
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # نخلي الكتابة واضحة على الشاشات المكبّرة
        except Exception:                        # لو فشل
            pass                                 # نتجاهل

    size = None                                  # مفيش حجم محدد
    if args.size:                                # لو اتحدد
        size = tuple(int(v) for v in args.size.lower().split("x"))  # "1366x768" -> (1366, 768)
    App(Network(NODES, EDGES), size=size, start_algorithm=args.algorithm).run()  # نبني التطبيق ونشغّله


if __name__ == "__main__":                       # لو الملف اتشغّل مباشرة
    main()                                       # نشغّل main