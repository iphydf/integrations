#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 The TokTok Team
#
# Render the PNG icons from tox.svg with rsvg-convert. Each size frames the
# padlock so its sides and bottom fall on whole pixels, which keeps small
# icons sharp.
set -eu
cd "$(dirname "$0")"

# Edges of the padlock in tox.svg.
left=21
right=235
top=-0.25
bottom=256.5

for size in 16 22 48; do
  viewbox=$(awk -v size="$size" -v l="$left" -v r="$right" -v t="$top" -v b="$bottom" 'BEGIN {
    # The widest lock with the same margin on each side that leaves a
    # pixel above and below it.
    for (w = size - 2; (b - t) * w / (r - l) > size - 1.5 || (size - w) % 2; --w) {}
    s = w / (r - l)
    printf "%.2f %.2f %.2f %.2f", l - (size - w) / 2 / s, b - (size - 1) / s, size / s, size / s
  }')
  sed "s/viewBox=\"[^\"]*\"/viewBox=\"$viewbox\"/" tox.svg |
    rsvg-convert -w "$size" -h "$size" -o "$size/tox.png"
done
