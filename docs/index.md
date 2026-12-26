---
layout: home
hero:
  name: Iris
  text: A routing daemon for Linux
  tagline: BGP, OSPF, IS-IS, Babel and more, written in pure Rust
  actions:
    - theme: brand
      text: A first BGP session
      link: /guide/first-session
    - theme: alt
      text: Installation
      link: /guide/installation
    - theme: alt
      text: Configuration
      link: /config/
features:
  - title: Mistakes are found early
    details: A misspelled or repeated option is an error with a file and line number. Check a change before applying it, and have it taken back if you lock yourself out.
    link: /guide/operation
  - title: Reloads without interruption
    details: Only the protocols that a change affects restart. The daemon itself can be upgraded while the kernel keeps forwarding packets.
    link: /guide/operation#restarting-iris
  - title: Policies in a language of their own
    details: Filters with functions, sets and variables read and change prefixes, AS paths, communities and metrics.
    link: /config/filters
  - title: Routing security
    details: Origin validation with RPKI, ASPA, BGP roles, TCP-AO and BGPsec.
    link: /config/rpki
  - title: VPNs and traffic engineering
    details: L3VPN and EVPN over MPLS, SRv6 and VXLAN, with segment routing, RSVP-TE and flow specifications.
    link: /config/vpn
  - title: No C libraries
    details: Nothing beyond the libc of the system, not even for cryptography. Protocols that you do not need can be left out of the build.
    link: /guide/installation#fewer-protocols
---
