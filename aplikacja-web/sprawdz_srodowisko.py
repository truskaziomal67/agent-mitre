#!/usr/bin/env python3
"""Wejście: sprawdza, czy komputer ma wszystko, czego potrzebuje aplikacja (logika w aplikacja/srodowisko.py, tylko biblioteka standardowa).

  python3 sprawdz_srodowisko.py --system   # programy w systemie i logowanie Claude (działa przed instalacją)
  python3 sprawdz_srodowisko.py --pelne    # dodatkowo pakiety z .venv, pobrane bazy, szablon, konto administratora
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))   # `python3 -I` nie dodaje katalogu skryptu

from aplikacja.srodowisko import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
