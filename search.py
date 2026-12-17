# ملف الـ search بأسلوب المعمل، وجنب كل سطر شرحه

graph = {                                    # الشبكة: dictionary، المفتاح = جهاز
  "INTERNET": [("SALES", 4.0), ("VPN", 3.0)],  # من INTERNET تقدر تروح SALES بتكلفة 4 أو VPN بتكلفة 3
  "SALES":    [("FILESRV", 2.0)],            # من SALES لـ FILESRV بتكلفة 2
  "VPN":      [("JUMP", 1.5), ("DEAD", 1.0)],  # VPN بيروح JUMP أو DEAD
  "JUMP":     [("BACKUP", 2.0)],             # JUMP بيروح BACKUP
  "DEAD":     [],                            # قايمة فاضية = طريق مسدود (مفيش خروج)
  "FILESRV":  [("CORE", 20.0)],              # FILESRV بيوصل CORE بس بتكلفة غالية 20
  "BACKUP":   [("CORE", 3.0)],               # BACKUP بيوصل CORE بتكلفة 3
  "CORE":     [],                            # الهدف، مفيش خروج منه
}                                            # قفلنا الـ graph

h_table = {                                  # جدول التقدير h: كام فاضل (تقدير) لحد الهدف
  "INTERNET": 3.0,                           # أرخص خط خارج من INTERNET
  "SALES":    2.0,                           # أرخص خط خارج من SALES
  "VPN":      1.0,                           # أرخص خط خارج من VPN
  "JUMP":     2.0,                           # أرخص خط خارج من JUMP
  "DEAD":     0.0,                           # مفيش خروج فالتقدير صفر
  "FILESRV":  20.0,                          # الخط الوحيد تكلفته 20
  "BACKUP":   3.0,                           # الخط الوحيد تكلفته 3
  "CORE":     0.0,                           # إحنا وصلنا فالباقي صفر
}                                            # قفلنا الـ h_table


def g_cost(path):                            # بتحسب التكلفة الحقيقية اللي اتدفعت على المسار
  total = 0                                  # نبدأ العداد من صفر
  for (node, cost) in path:                  # نلف على كل عنصر (جهاز، تكلفة الوصول له)
    total += cost                            # نجمع التكلفة
  return total                               # نرجّع المجموع


def greedy_f_cost(path):                     # مفتاح الترتيب في Greedy
  last_node = path[-1][0]                    # آخر جهاز في المسار (الـ [0] ياخد الاسم مش التكلفة)
  h_cost = h_table[last_node]                # التقدير بتاعه من الجدول
  return h_cost, last_node                   # نرتب بالـ h، ولو اتساويوا نرتب بالاسم


def a_star_f_cost(path):                     # مفتاح الترتيب في A*
  last_node = path[-1][0]                    # آخر جهاز في المسار
  f_cost = g_cost(path) + h_table[last_node] # f = اللي دفعناه g + التقدير h
  return f_cost, last_node                   # نرتب بالـ f، والاسم للتعادل


def bfs(graph, start, goal):                 # بحث بالعرض: أقل عدد قفزات
  visited = []                               # الأجهزة اللي اتفتحت قبل كده
  queue = [[(start, 0)]]                     # الطابور فيه مسار واحد: البداية بتكلفة 0
  while queue:                               # طول ما فيه مسارات مستنية
    path = queue.pop(0)                      # ناخد أول مسار (FIFO: الأقدم الأول)
    node = path[-1][0]                       # الجهاز اللي واقفين عنده
    if node in visited:                      # لو اتفتح قبل كده
      continue                               # نتجاهله ونكمل
    visited.append(node)                     # نعلّم إننا فتحناه
    if node == goal:                         # لو ده الهدف
      return path, len(visited)              # نرجّع المسار وعدد الأجهزة المفتوحة
    else:                                    # غير كده نكمل توسيع
      adjecent_nodes = graph.get(node, [])   # جيران الجهاز (قايمة فاضية لو مفيش)
      for (child, cost) in adjecent_nodes:   # لكل جار وتكلفة الخط له
        new_path = path.copy()               # ننسخ المسار (عشان مانبوظش الأصلي)
        new_path.append((child, cost))       # نضيف الجار في آخر النسخة
        queue.append(new_path)               # نحط المسار الجديد في آخر الطابور
  return None, len(visited)                  # الطابور خلص ومالقيناش هدف


def dfs(graph, start, goal, max_depth=5):    # بحث بالعمق: بيجمع كل المسارات لحد عمق معين
  all_paths = []                             # هنخزن فيها كل المسارات اللي وصلت للهدف
  opened = 0                                 # عداد الأجهزة اللي اتفتحت
  queue = [[(start, 0)]]                     # بنبدأ بمسار البداية
  while queue:                               # طول ما فيه مسارات
    path = queue.pop(-1)                     # ناخد آخر مسار (LIFO: الأحدث الأول = عمق)
    node = path[-1][0]                       # الجهاز الحالي
    opened += 1                              # فتحنا جهاز
    if node == goal:                         # لو وصلنا للهدف
      all_paths.append(path)                 # نخزّن المسار ونكمل نشوف غيره
    elif len(path) - 1 < max_depth:          # لو لسه ماوصلناش أقصى عمق (عدد القفزات = الطول - 1)
      adjecent_nodes = graph.get(node, [])   # جيران الجهاز
      for (child, cost) in adjecent_nodes:   # لكل جار
        nodes_in_path = [n for (n, c) in path]  # أسماء الأجهزة اللي في المسار الحالي بس
        if child not in nodes_in_path:       # مانرجعش لجهاز مرينا عليه في نفس المسار (يمنع اللف)
          new_path = path.copy()             # ننسخ المسار
          new_path.append((child, cost))     # نضيف الجار
          queue.append(new_path)             # نحطه في الستاك
  return all_paths, opened                   # نرجّع كل المسارات وعدد المفتوح


def greedy(graph, start, goal):              # Greedy: بيختار الأقل h بس
  visited = []                               # الأجهزة المفتوحة
  queue = [[(start, 0)]]                     # نبدأ بمسار البداية
  while queue:                               # طول ما فيه مسارات
    queue.sort(key=greedy_f_cost)            # نرتب الطابور بالأقل h (الأحسن شكلاً يبقى الأول)
    path = queue.pop(0)                      # ناخد أول مسار (الأقل h)
    node = path[-1][0]                       # الجهاز الحالي
    if node in visited:                      # لو اتفتح قبل كده
      continue                               # نتجاهله
    visited.append(node)                     # نعلّم إنه اتفتح
    if node == goal:                         # لو الهدف
      return path, len(visited)              # نرجّع المسار والعدد
    else:                                    # غير كده نوسّع
      adjecent_nodes = graph.get(node, [])   # الجيران
      for (child, cost) in adjecent_nodes:   # لكل جار
        new_path = path.copy()               # ننسخ المسار
        new_path.append((child, cost))       # نضيف الجار
        queue.append(new_path)               # نحطه في الطابور
  return None, len(visited)                  # مالقيناش مسار


def a_star(graph, start, goal):              # A*: بيختار الأقل g + h
  visited = []                               # الأجهزة المفتوحة
  queue = [[(start, 0)]]                     # نبدأ بمسار البداية
  while queue:                               # طول ما فيه مسارات
    queue.sort(key=a_star_f_cost)            # نرتب بالأقل f = g + h
    path = queue.pop(0)                      # ناخد الأرخص تكلفة متوقعة
    node = path[-1][0]                       # الجهاز الحالي
    if node in visited:                      # لو اتفتح قبل كده
      continue                               # نتجاهله
    visited.append(node)                     # نعلّم إنه اتفتح
    if node == goal:                         # لو الهدف
      return path, len(visited)              # نرجّع المسار والعدد
    else:                                    # غير كده نوسّع
      adjecent_nodes = graph.get(node, [])   # الجيران
      for (child, cost) in adjecent_nodes:   # لكل جار
        new_path = path.copy()               # ننسخ المسار
        new_path.append((child, cost))       # نضيف الجار
        queue.append(new_path)               # نحطه في الطابور
  return None, len(visited)                  # مالقيناش مسار


def show(path):                              # بتحوّل المسار لنص للطباعة
  return " -> ".join([n for (n, c) in path]) # نربط أسماء الأجهزة بسهم


solution, opened = bfs(graph, "INTERNET", "CORE")   # نشغّل BFS من INTERNET للـ CORE
print("BFS    :", show(solution), "| cost", g_cost(solution), "| opened", opened)  # نطبع المسار والتكلفة والعدد

paths, opened = dfs(graph, "INTERNET", "CORE")      # نشغّل DFS ونجمع كل المسارات
print("DFS    :", len(paths), "paths | opened", opened)  # نطبع عدد المسارات
for p in paths:                              # لكل مسار لقيناه
  print("        ", show(p), "| cost", g_cost(p))  # نطبعه مع تكلفته

solution, opened = greedy(graph, "INTERNET", "CORE")  # نشغّل Greedy
print("Greedy :", show(solution), "| cost", g_cost(solution), "| opened", opened)  # نطبع النتيجة

solution, opened = a_star(graph, "INTERNET", "CORE")  # نشغّل A*
print("A*     :", show(solution), "| cost", g_cost(solution), "| opened", opened)  # نطبع النتيجة