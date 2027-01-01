#!/usr/bin/env python3
"""DACH 独立站合规扫描零依赖直跑脚本入口。"""

from __future__ import annotations

import sys
from pathlib import Path

# 将仓内 src 目录加入模块搜索路径，支持零安装直接运行
_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from dach_abmahnung_check.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
