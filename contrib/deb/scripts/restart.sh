#!/bin/sh
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    exec sudo yggdrasil restart
fi
exec yggdrasil restart