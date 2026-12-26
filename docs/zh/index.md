---
layout: home
hero:
  name: Iris
  text: Linux 路由守护进程
  tagline: 支持 BGP、OSPF、IS-IS、Babel 等协议，用纯 Rust 编写
  actions:
    - theme: brand
      text: 第一个 BGP 会话
      link: /zh/guide/first-session
    - theme: alt
      text: 安装
      link: /zh/guide/installation
    - theme: alt
      text: 配置手册
      link: /zh/config/
features:
  - title: 配置错误尽早发现
    details: 选项拼错或重复都会报错，并给出文件名和行号。改动可以先检查再应用；万一把自己断在外面，还能自动恢复。
    link: /zh/guide/operation
  - title: 重载不中断
    details: 只重启受改动影响的协议。升级 Iris 本身时，内核也可以继续转发。
    link: /zh/guide/operation#重启-iris
  - title: 专门的过滤器语言
    details: 支持函数、集合和变量，可以读写前缀、AS 路径、团体属性和各种度量。
    link: /zh/config/filters
  - title: 路由安全
    details: RPKI 源验证、ASPA、BGP 角色、TCP-AO 和 BGPsec。
    link: /zh/config/rpki
  - title: VPN 与流量工程
    details: 基于 MPLS、SRv6 和 VXLAN 的 L3VPN 与 EVPN，以及分段路由、RSVP-TE 和流规则。
    link: /zh/config/vpn
  - title: 不依赖 C 库
    details: 只用到系统自带的 libc，加密也不例外。编译时可以去掉不需要的协议。
    link: /zh/guide/installation#只编译需要的协议
---
