#!/bin/sh
# Reruns every probe; output of each goes to out/<name>.txt
cd "$(dirname "$0")" && mkdir -p out
for s in fx_basic p_pos p_rename p_rename2 p_rename3 p_rename4 p_rename5 p_diag p_hover p_hover2 p_verify p_verify2 p_timeout p_proto p_misc p_final; do
  python3 $s.py > out/$s.txt 2>&1; echo "$s exit=$?"
done
