#!/usr/bin/env bash
# 金标向量自检：javac 编译到临时目录后运行 SelfTest，失败非零退出。
set -euo pipefail
cd "$(dirname "$0")"

BUILD_DIR=$(mktemp -d)
trap 'rm -rf "$BUILD_DIR"' EXIT

javac -encoding UTF-8 -d "$BUILD_DIR" \
  src/dev/xiaodou/epay/EpaySign.java \
  src/dev/xiaodou/epay/EpayClient.java \
  test/dev/xiaodou/epay/SelfTest.java

java -cp "$BUILD_DIR" dev.xiaodou.epay.SelfTest
