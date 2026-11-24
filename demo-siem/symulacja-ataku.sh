#!/usr/bin/env bash
# Zachowane dla zgodności: to samo co  ./symulacja.sh ssh
exec "$(dirname "${BASH_SOURCE[0]}")/symulacja.sh" ssh
