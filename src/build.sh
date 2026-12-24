#!/bin/sh
set -eu
for file in src/*.cpp; do
    g++ -Wall -Wextra -Wpedantic -std=c++20 -O2 "$file" -o "$(basename "$file" .cpp)"
done
