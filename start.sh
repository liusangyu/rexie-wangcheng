#!/bin/sh
# 热血王城联机服务启动脚本 (v64 守护版: setsid脱离终端+SIGHUP免疫, 在 server.js 所在目录运行)
# 端口可用环境变量改: PORT=9000 sh start.sh
#
# 守护规则:
# - node 崩溃/被 kill -9/非0退出 -> 2 秒后自动重启, 重启次数和时间写 server-guard.log
# - node 收到 SIGTERM/SIGINT 干净退出(退出码0, 落盘后) -> 守护跟着停, 不再拉起
#
# 部署停服方法(重要, 二选一, 都能干净停掉守护, 不会新旧打架):
#   kill $(cat rexie.pid)        # 停守护(守护会转交 SIGTERM 给 node 落盘退出)
#   kill <8765的node进程PID>     # 直接停 node(SIGTERM): node 落盘退出码0, 守护识别后一起停
# 部署流程不变: 上面任一停服 -> 解压新包(排除 saves.json/boss-state.json) -> nohup sh start.sh &
cd "$(dirname "$0")"
# v64: 守护自身脱离终端会话(setsid新会话), 终端关闭的SIGHUP传不到守护和node; pid不变, wait/停服逻辑不受影响
if [ -z "$REXIE_SETSID" ]; then REXIE_SETSID=1 exec setsid sh "$0" "$@"; fi
export REXIE_SETSID=1
export PORT="${PORT:-8765}"
echo $$ > rexie.pid
RESTARTS=0
CHILD=""
stop_guard() {
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] 守护收到停服信号, 转交 node 落盘退出" >> server-guard.log
  if [ -n "$CHILD" ]; then kill -TERM "$CHILD" 2>/dev/null; wait "$CHILD" 2>/dev/null; fi
  rm -f rexie.pid rexie-node.pid
  exit 0
}
trap stop_guard TERM INT
trap "" HUP
while true; do
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] 启动 node server.js 端口 $PORT (第 $((RESTARTS+1)) 次)" >> server-guard.log
  node server.js < /dev/null >> rexie.log 2>&1 &
  CHILD=$!
  echo "$CHILD" > rexie-node.pid
  wait "$CHILD"
  CODE=$?
  CHILD=""
  if [ "$CODE" -eq 0 ]; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] node 干净退出(部署停服), 守护停止" >> server-guard.log
    rm -f rexie.pid rexie-node.pid
    exit 0
  fi
  RESTARTS=$((RESTARTS+1))
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] node 异常退出 code=$CODE, 累计重启 $RESTARTS 次, 2 秒后拉起" >> server-guard.log
  sleep 2
done
