<div align="center">

# 🛡️ AttackPath Analyzer

**Find the cheapest way into a network, and which device to lock first.**

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?logo=python&logoColor=white&style=flat-square)
![No dependencies](https://img.shields.io/badge/dependencies-none-2FD27A?style=flat-square)
![tkinter](https://img.shields.io/badge/GUI-tkinter-7FD7FF?style=flat-square)
![Course](https://img.shields.io/badge/Introduction%20to%20AI-C08BFF?style=flat-square)

<img src="network.png" alt="The 18-device network with the cheapest attack path in green" width="860">

</div>

## What it does

- Models a company network as a graph: **18 devices**, **48 possible attack steps**.
- Searches for the cheapest route from `Internet` to `Core Database` with **BFS, DFS, Greedy and A\***.
- Replays each search one device at a time, so you can *see* how it thinks.
- Lets you **click a device to lock it** and shows the best attack that is left.

## Quick start

```bash
git clone https://github.com/<mo-morgan-cody>/attackpath-analyzer.git
cd attackpath-analyzer
python attackpath.py
```

Needs Python 3.8+ with `tkinter`. It is bundled on Windows and macOS. On Ubuntu or Debian: `sudo apt install python3-tk`.

Optional flags:

```bash
python attackpath.py --size 1366x768 --algorithm astar
```

## Results

The cheapest attack costs **13.0**:

> Internet → Sales Laptop → File Server → Backup Server → Core Database

<div align="center">
<img src="results.png" alt="Bar charts comparing cost and devices opened for each algorithm" width="860">
</div>

| Algorithm | Frontier | Cost | Hops | Opened | Note |
|---|---|---:|---:|---:|---|
| **BFS** | queue, FIFO | 18.4 | 3 | 18 | Fewest hops, ignores cost |
| **DFS** | stack, LIFO | 20.2 | 4 | 92 paths | Counts every path up to depth 5 |
| **Greedy** | priority queue on `h` | 16.6 | 4 | 6 | Fast, but hits 1 dead end |
| **A\*** | priority queue on `g + h` | 13.0 | 4 | 13 | **Cheapest**, fewer opens than Dijkstra |
| **Dijkstra** | priority queue on `g` | 13.0 | 4 | 17 | Reference answer |

**Takeaway:** A\* finds the same cheapest path as Dijkstra but opens 4 fewer devices.

## How it works

### 1. Each step has a price

```text
cost = 0.6 × difficulty + 0.4 × (10 × (1 − probability))
```

Hard or unlikely steps cost more. Example: `Internet → Sales Laptop` has difficulty 1 and probability 0.5, so it costs `0.6 + 2.0 = 2.6`.

### 2. Four ways to search

| Algorithm | It picks next... |
|---|---|
| BFS | the device that is the fewest hops away |
| DFS | the newest device (goes deep first) |
| Greedy | the device that *looks* closest to the goal (`h`) |
| A\* | the lowest `g + h`: cost so far plus estimate left |

### 3. Locking a device

Click a device and the app removes it, then recomputes the cheapest attack. The difference tells you how valuable that device was to the attacker:

| Device locked | Cheapest attack costs more by |
|---|---:|
| Backup Server | +4.0 |
| File Server | +2.8 |
| Sales Laptop | +0.6 |

## Using the app

| Action | Result |
|---|---|
| **BFS / DFS / Greedy / A\*** | Runs and animates that algorithm |
| **Click a device** | Locks or unlocks it (not the start or target) |
| **Reset** or `Esc` / `F5` | Clears the search and all locks |

Colors: **cyan** opened · **green** final path · **red** dead end or locked · **gold** best route around the locks.

## Project structure

```text
.
├── attackpath.py          # the full app: data, searches, layout, UI
├── search_lab_style.py    # the same searches, written like the lab code
├── AttackPath_Guide.pdf   # line-by-line walkthrough (Arabic)
├── Search_Trees.pdf       # search tree of each algorithm (Arabic)
├── network.png
├── results.png
└── README.md
```

<details>
<summary><b>The A\* heuristic</b></summary>

<br>

```text
h(n) = cheapest_edge × (hops_left(n) − 1) + cheapest_edge_into_target
```

`hops_left` comes from a reverse BFS from the target. The estimate never goes above the real remaining cost, so A\* is still guaranteed to return the cheapest path.

</details>

<details>
<summary><b>Lab-style version of the searches</b></summary>

<br>

`search_lab_style.py` runs the four searches on a small 8-device network. It keeps whole paths in the queue: `queue.pop(0)` for BFS, `queue.pop(-1)` for DFS, and `queue.sort(key=...)` for Greedy and A\*. It is the easiest file to read first.

```bash
python search_lab_style.py
```

</details>

<details>
<summary><b>Arabic text looks wrong?</b></summary>

<br>

Some Tk builds shape Arabic themselves, others do not. The flag `ENABLED` in `attackpath.py` turns the app's own shaping on or off. It is `False` by default. If Arabic labels look reversed or unjoined, flip it.

</details>

## Ideas for next steps

- [ ] Load the network from a JSON file
- [ ] Minimax / Alpha-Beta for an attacker-versus-defender mode
- [ ] Give each device a business value, not only the final target

## Author

Made by **Kemia** for the Introduction to AI course.
Add a `LICENSE` file (for example MIT) before publishing.
