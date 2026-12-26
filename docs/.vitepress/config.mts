import { defineConfig, type DefaultTheme } from "vitepress";
import iris from "./iris.tmLanguage.json" with { type: "json" };

const REPOSITORY = "https://github.com/BitrateLLC/Iris";

/** Every page, once: its path, its English title and its Chinese one. */
const PAGES: [en: string, zh: string, pages: [path: string, en: string, zh: string][]][] = [
  ["Guide", "入门", [
    ["guide/introduction", "What Iris is", "Iris 是什么"],
    ["guide/installation", "Installation", "安装"],
    ["guide/first-session", "A first BGP session", "第一个 BGP 会话"],
    ["guide/examples", "Example configurations", "配置示例"],
    ["guide/operation", "Changes and restarts", "修改配置与重启"],
    ["guide/troubleshooting", "Troubleshooting", "故障排查"],
  ]],
  ["Basics", "配置基础", [
    ["config/", "Configuration format", "配置格式"],
    ["config/filters", "Filter language", "过滤器语言"],
    ["config/tables", "Static, direct, kernel, pipe, aggregate", "静态、直连、内核、管道、聚合"],
    ["config/vrf", "VRFs", "VRF"],
  ]],
  ["Routing protocols", "路由协议", [
    ["config/bgp", "BGP", "BGP"],
    ["config/ospf", "OSPF", "OSPF"],
    ["config/isis", "IS-IS", "IS-IS"],
    ["config/babel", "Babel", "Babel"],
    ["config/rip", "RIP", "RIP"],
    ["config/rift", "RIFT", "RIFT"],
    ["config/bfd", "BFD", "BFD"],
    ["config/rpki", "RPKI, ASPA and BGPsec", "RPKI、ASPA 与 BGPsec"],
  ]],
  ["Local networks", "局域网", [
    ["config/vrrp", "VRRP", "VRRP"],
    ["config/radv", "Router advertisements", "路由器通告"],
    ["config/multicast", "Multicast", "组播"],
    ["config/nhrp", "NHRP", "NHRP"],
  ]],
  ["MPLS, SRv6 and VPNs", "MPLS、SRv6 与 VPN", [
    ["config/mpls", "MPLS", "MPLS"],
    ["config/traffic-engineering", "Traffic engineering", "流量工程"],
    ["config/srv6", "SRv6", "SRv6"],
    ["config/vpn", "VPNs", "VPN"],
    ["config/flowspec", "Flow specifications", "流规则"],
  ]],
  ["Monitoring and automation", "监控与自动化", [
    ["config/monitoring", "MRT, BMP and BGP-LS", "MRT、BMP 与 BGP-LS"],
    ["reference/yang", "YANG, NETCONF, RESTCONF", "YANG、NETCONF、RESTCONF"],
  ]],
  ["Reference", "参考", [
    ["reference/commands", "Commands", "命令"],
    ["reference/rfcs", "Protocols and RFCs", "协议与 RFC"],
  ]],
];

function sidebar(prefix: string, language: 0 | 1): DefaultTheme.SidebarItem[] {
  return PAGES.map((group) => ({
    text: group[language],
    items: group[2].map((page) => ({ text: page[language + 1], link: prefix + page[0] })),
  }));
}

function nav(prefix: string, language: 0 | 1): DefaultTheme.NavItem[] {
  const text = [
    ["Guide", "入门"],
    ["Configuration", "配置"],
    ["Commands", "命令"],
  ].map((t) => t[language]);
  return [
    { text: text[0], link: `${prefix}guide/introduction`, activeMatch: "/guide/" },
    { text: text[1], link: `${prefix}config/`, activeMatch: "/config/" },
    { text: text[2], link: `${prefix}reference/commands`, activeMatch: "/reference/" },
  ];
}

const editLink = `${REPOSITORY}/edit/main/docs/:path`;

export default defineConfig({
  title: "Iris",
  // GitHub Pages serves the site below the name of the repository.
  base: process.env.DOCS_BASE || "/Iris/",
  cleanUrls: true,
  lastUpdated: true,
  srcExclude: ["yang/**"],
  markdown: {
    // `with { type: "json" }` makes the names literals, which Shiki's types do not expect.
    languages: [iris as never],
  },
  themeConfig: {
    socialLinks: [{ icon: "github", link: REPOSITORY }],
    search: {
      provider: "local",
      options: {
        miniSearch: {
          options: {
            // Chinese has no spaces between words: index it by single characters.
            tokenize: (text) =>
              text.toLowerCase().match(/\p{Script=Han}|[\p{L}\p{N}_]+(?:-[\p{L}\p{N}_]+)*/gu) ?? [],
          },
          searchOptions: { combineWith: "AND", fuzzy: false, prefix: true },
        },
        locales: {
          zh: {
            translations: {
              button: { buttonText: "搜索", buttonAriaLabel: "搜索文档" },
              modal: {
                displayDetails: "显示详情",
                noResultsText: "没有结果：",
                resetButtonTitle: "清除",
                footer: { selectText: "打开", navigateText: "切换", closeText: "关闭" },
              },
            },
          },
        },
      },
    },
  },
  locales: {
    root: {
      label: "English",
      lang: "en",
      description: "A routing daemon for Linux, written in pure Rust",
      themeConfig: {
        nav: nav("/", 0),
        sidebar: sidebar("/", 0),
        outline: [2, 3],
        editLink: { pattern: editLink, text: "Edit this page" },
      },
    },
    zh: {
      label: "简体中文",
      lang: "zh-CN",
      link: "/zh/",
      description: "用纯 Rust 编写的 Linux 路由守护进程",
      themeConfig: {
        nav: nav("/zh/", 1),
        sidebar: sidebar("/zh/", 1),
        outline: { level: [2, 3], label: "本页内容" },
        editLink: { pattern: editLink, text: "编辑此页" },
        docFooter: { prev: "上一页", next: "下一页" },
        lastUpdated: { text: "最后更新" },
        darkModeSwitchLabel: "外观",
        lightModeSwitchTitle: "切换到浅色模式",
        darkModeSwitchTitle: "切换到深色模式",
        sidebarMenuLabel: "目录",
        returnToTopLabel: "回到顶部",
        langMenuLabel: "切换语言",
        notFound: {
          title: "页面不存在",
          quote: "链接可能已经失效。",
          linkText: "回到首页",
          linkLabel: "回到首页",
        },
      },
    },
  },
});
