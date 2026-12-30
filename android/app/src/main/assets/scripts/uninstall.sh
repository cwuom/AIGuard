#!/system/bin/sh
# AIGuard 卸载：停掉看门狗与守护进程，撤销防火墙、恢复 IPv6 与私人 DNS，删除开机脚本。
# 加 --purge 同时删除设置、订阅和日志
DIR=/data/adb/aiguard
touch "$DIR/uninstalling" 2>/dev/null
rm -f /data/adb/service.d/aiguard.sh
for p in /proc/[0-9]*; do
  cmd="$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)"
  case "$cmd" in
    *aiguard/watchdog.sh*|aiguardd*) kill -9 "${p#/proc/}" 2>/dev/null ;;
  esac
done
if [ -f "$DIR/aiguard.apk" ]; then
  CLASSPATH="$DIR/aiguard.apk" /system/bin/app_process /system/bin com.aiguard.daemon.DaemonMain --teardown
fi
# 兜底：守护进程无法启动时也要拆掉防火墙
for t in iptables ip6tables; do
  for c in AIGUARD_OUT AIGUARD_OUT6; do
    while /system/bin/$t -w -D OUTPUT -j $c 2>/dev/null; do :; done
    /system/bin/$t -w -F $c 2>/dev/null; /system/bin/$t -w -X $c 2>/dev/null
  done
done
for t in iptables ip6tables; do
  c=AIGUARD_LAN; [ "$t" = ip6tables ] && c=AIGUARD_LAN6
  while /system/bin/$t -w -D INPUT -j $c 2>/dev/null; do :; done
  /system/bin/$t -w -F $c 2>/dev/null; /system/bin/$t -w -X $c 2>/dev/null
  c=AIGUARD_FWD; [ "$t" = ip6tables ] && c=AIGUARD_FWD6
  while /system/bin/$t -w -D FORWARD -j $c 2>/dev/null; do :; done
  /system/bin/$t -w -F $c 2>/dev/null; /system/bin/$t -w -X $c 2>/dev/null
done
while /system/bin/iptables -w -t nat -D OUTPUT -j AIGUARD_DNS 2>/dev/null; do :; done
/system/bin/iptables -w -t nat -F AIGUARD_DNS 2>/dev/null; /system/bin/iptables -w -t nat -X AIGUARD_DNS 2>/dev/null
/system/bin/iptables -w -F AIGUARD_CN 2>/dev/null; /system/bin/iptables -w -X AIGUARD_CN 2>/dev/null

# APK 缺失或守护进程恢复失败时，仍要保留原先「没有设置这个键」的状态
restore_tether_offload() {
  backup="$DIR/state/tether_offload"
  [ -e "$backup" ] || return 0
  [ -f "$backup" ] && [ ! -L "$backup" ] || return 1
  bytes=$(wc -c < "$backup") || return 1
  # 允许任意前导零，但不读取超过 16 KiB 页设备单参数上限的异常备份
  [ "$bytes" -ge 1 ] && [ "$bytes" -le 524287 ] || return 1
  original=$(cat "$backup") || return 1
  # 命令替换会吞掉尾部换行，不能把损坏的备份当作合法值
  [ "${#original}" -eq "$bytes" ] || return 1
  key=tether_offload_disabled
  if [ "$original" = null ]; then
    /system/bin/settings delete global "$key" || return 1
  else
    digits=${original#-}
    case "$digits" in ''|*[!0-9]*) return 1 ;; esac
    limit=2147483647
    [ "$digits" = "$original" ] || limit=2147483648
    # 只对范围检查去掉前导零，避免 shell 按八进制解析，写入和回读仍使用原文
    digits=$(printf '%s\n' "$digits" | sed 's/^0*//') || return 1
    [ "${#digits}" -le 10 ] || return 1
    if [ "${#digits}" -eq 10 ] && [ "$digits" \> "$limit" ]; then return 1; fi
    /system/bin/settings put global "$key" "$original" || return 1
  fi
  observed=$(/system/bin/settings get global "$key") || return 1
  [ "$observed" = "$original" ] || return 1
  rm -f "$DIR/state/tether_restart" || return 1
  rm -f "$backup"
}

if ! restore_tether_offload; then
  echo "热点硬件加速设置恢复失败，已保留备份，请重试卸载" >&2
  exit 1
fi
if [ "$1" = "--purge" ]; then
  rm -rf "$DIR"
else
  rm -f "$DIR/aiguard.apk" "$DIR/watchdog.sh" "$DIR/ipc_token" "$DIR/uninstalling"
  rm -rf "$DIR/bin" "$DIR/run"
fi
echo "AIGUARD_UNINSTALL_OK"
