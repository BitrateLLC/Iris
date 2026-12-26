# 修改配置与重启

## 修改配置

`irisctl configure` 重新读取配置文件，只重启有变化的协议。过滤器和 `damping` 选项的改动不需要重启协议。

- `irisctl configure --check` 不改动任何东西，只显示哪些协议会启动、停止或重启，以及与当前运行配置不同的行。
- `irisctl configure --confirm-within 5m` 应用新配置；如果 5 分钟内没有执行 `irisctl confirm`，就恢复上一份配置。适合可能让自己断线的改动。
- `irisctl rollback` 恢复上一次 `configure` 之前的配置，再执行一次则又换回来。Iris 只记住这一份，重启后不再保留。

恢复旧配置不会改动配置文件，请在 Iris 下次读取之前把文件改好。`router-id`、`control-socket` 和路由表的地址族只有重启 Iris 才能更改。

## 重启 Iris

`irisctl graceful-restart` 用已安装的 `irisd` 替换正在运行的进程，例如在升级之后，期间转发不中断。它会先检查配置文件，有错误时什么也不做。

内核中的路由保持不动，同时请支持优雅重启的 BGP 邻居（RFC 4724）、OSPF 邻居（RFC 3623、RFC 5187）和 IS-IS 邻居（RFC 5306）也保留路由。新进程等邻居重新发来路由后（最多等 4 分钟），才会改动内核路由并通告自己的路由。

- BGP 需要 `graceful-restart on;`（默认值），并且邻居支持该功能。其他邻居会先删除路由，等会话恢复后再学回来。
- 使用 BFD 时，邻居可能察觉到中断，仍然删除路由。
- MPLS 标签保持不变。只有 RSVP-TE 隧道会中断，因为需要重新建立。
- `systemctl restart iris` 是普通重启，会删除路由。
