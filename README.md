# TYTO

<!-- Need a screenshot so ill just placeholder this bullshit.... -->
<p align="center">
  <img src="https://www.publicdomainpictures.net/pictures/50000/velka/barn-owl-on-the-black-background.jpg" alt="TYTO" width="800">
</p>
<p align="center"><i>TYTO, my in-house made IDS for Linux. Alerts that explain themselves, by analysts for analysts ^^</i></p>

Soooooo as you may already know I sit in a SOC doing L1 triage, staring at alerts alllllll day. And most of them are junk, trash and spam. Not because nothing happened BUT because the data is scrambled, there's too much junk and not enough good stuff and hey you end up doing the parsing in your head surviving off of caffiene. So I figured why not build the thing I actually want to look at.


## The Start

This project started as of 27-Nov-2026. I wanted something to beef up my portfolio and the only seed idea I had atm was the Barn Owl (the white one, Deftones diamond eyes cover art owl). So it sparked a series of thoughts cus I love owls and cyber. Its silent, sees everything in the dark, and picks out shit from noise well. Pretty much what an IDS should do. The original project name was going to be "BarnOwl" but wasn't sharp enough so it became **TYTO**, from *Tyto alba*, the barn owl's Latin name. Just needed that edge LOL

# What I Want It To Be

## Alerts that explain themselves
Every alert tells you what happened. Who did it, what got hit and how sure TYTO is and what to do next. Inspired by how Sophos does firewall logs: the parsed view right next to the raw, with raw split in 2 stages.

1. **card**: the human one, easy shit
2. **semi raw**: one key=value (or json) line per alert, for machines / Sentinel later
3. **raw**: every single event, only with `-v`

```
[HIGH] portscan
tl;dr  portscan from 10.0.0.66: 24 ports on 10.0.0.5 in 3.2s
who    10.0.0.66
target FileServer (10.0.0.5)
seen   new, first showed up 4s ago
conf   high
mitre  Discovery T1046
next   is 10.0.0.66 yours? if not, isolate it
inc    TYTO-INC-20261128-A3F09C
```

## What's in so far
- **portscan**, **bruteforce** on login ports and **honeyports** (decoy ports nobody legit should ever touch, so nmap activity or some script kiddie)
- **first seen**, so you know if the attacker is new or been around since whenever
- **incidents**, same attacker = one ID, not 500 cards of the same shit as merging tickets or incidents get very irritating.
- **assets**, names your boxes and bumps sev if a crit one gets hit
- **pcap replay**, run it off a file, no root, works on windows too (for my fellow L1's ^^)

## Where it's going
Tiny and zero config, so Pi home users can just tie it to their DNS setup (AdGuard / PiHole). DNS detection, blocklists and a Sentinel sink are stubbed and up next. Way later I want it moddable with plugins, like the Cyberpunk 2077 modding scene where its open and encouraged.

Also reason why I mention Pi is so that a larger part of the homelabbing community can join in and I myself started on a Pi-4.

But the general goal is Proxmox homelabs. Linux servers or small to medium sized orgs. And with that obviously all the functions are available to them, but course I had to include Pi for smaller realistic things.

## Run it
```
go build -o tyto .
sudo ./tyto -i eth0          # live, needs root or CAP_NET_RAW
./tyto -r capture.pcap       # replay a file
```
`assets.json` and `honey.json` are optional, see the `.example.json` files.

I am open about my usage with AI assistance, this is a Claude assisted project. And this .MD structure is assisted too cus I am not all too familiar with how formatting works yet.

<a href="https://nullsec.nl">
  <img src="https://nullsec.nl/88x31.gif?v=1" alt="NullSec" width="88" height="31">
</a>
