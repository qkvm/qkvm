# The qKVM Guide

qKVM is a self-hosted screen wall and command center for IP KVMs. It works with GL.iNet Comet
devices (GL-RM10 / GL-RM1 and the four-port Comet X GL-RM4PE, GLKVM firmware), which share
the PiKVM `kvmd` API, and with JetKVM.
One page shows a live picture and the status of every KVM, and lets you act on one machine
or on many at once, or take one machine's keyboard and mouse in the browser. Servers with a
management controller of their own (a BMC) go on the same wall, with their power state and
health, and their screen where the controller's console can be read; and so do business PCs
with Intel AMT, any machine with a VNC server, and virtual machines on Proxmox
VE. Nothing goes through anyone's cloud: qKVM talks to each device directly, over your LAN or
Tailscale.

qKVM is an independent project. It is not affiliated with GL.iNet, PiKVM or JetKVM.

## Run it

Native video processing requires Linux x86-64/ARM64 or Windows with the video
sandbox available. macOS and other unverified platforms currently refuse these
video paths, including JetKVM's combined video/control connection; they do not
fall back to an unsandboxed decoder. See [Native video isolation](SECURITY.md#native-video-isolation)
for platform requirements and limitations.

**As a program** (Python 3.11 or newer):

```
pip install qkvm
qkvm
```

Then open http://127.0.0.1:8787/. Settings are kept in the
folder `.qkvm` in your home folder (on Windows `%USERPROFILE%\.qkvm`), whatever folder you
start it from; `--data-dir` puts them elsewhere. This is "the data folder" below, and qKVM
says where it is every time it starts. Its independent server storage key is kept outside
that directory, by default in `<data-directory>.keys/vault.key`. Back up that key separately.

Where the system's Python refuses `pip install` outside an environment of its own (Debian,
Ubuntu and others do), `pipx install qkvm` does the same and makes that environment for you.

On Windows, use Python 3.11.9 or a later 3.11, or 3.12.3 or newer. Earlier ones have a fault that can
end a program as it stops. Since 0.6.0 qKVM works around it, for the wall, and says so at its start.

**As a container:**

```
docker run -d --name qkvm --restart unless-stopped --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true -p 8787:8787 -v qkvm-data:/data -v qkvm-keys:/keys qkvm/qkvm --https --setup-code
```

Then open `https://<this machine>:8787/` and choose a password using the setup code
shown by `docker logs qkvm`. Verify the generated certificate on the host before trusting
it in the browser, or install a certificate trusted by your clients. These instructions
and the supplied Compose file enable HTTPS and protect remote first-account creation
with a setup code from the first request. Existing accounts are preserved.

The image is there for amd64 and arm64 (the same
one is at `ghcr.io/qkvm/qkvm`) and runs as an unprivileged user; settings live in the
`qkvm-data` volume. (If you mount a folder of your own at `/data` instead, it has to be
writable by that user, uid 10001. Where a start refuses files of another account there, the
lines it gives name the paths inside the container and the user by that number.) The
[`docker-compose.yml`](https://github.com/qkvm/qkvm/blob/main/docker-compose.yml) in the
source runs it the same way and locked down further, on a read-only file system and without
capabilities: put that file in a folder and run `docker compose up -d` there. To update,
`docker compose pull && docker compose up -d`; without compose, `docker pull qkvm/qkvm`,
then remove the container and run it again.

The `qkvm-keys` volume contains the independent server storage key and must survive every
container replacement. Back it up separately from `qkvm-data`; a copy of both can open the
stored vault. A copied data volume plus an account password or its automatic-unlock key is
insufficient without the server storage key. For a separately managed key, bind-mount its file
read-only and set `QKVM_VAULT_KEY_FILE`. The key file has to be a regular file, not a link, owned
by the account qKVM runs as (uid 10001 in the image) with permissions 0400 or 0600: Kubernetes
secret volumes (links) and Docker swarm secrets (owned by root) are refused as they are.
`QKVM_UNLOCK_FILE` controls the inner automatic
unlocking policy and is a different key. See [Security](SECURITY.md) for migration, backup
and locked-start behavior.

To run it in a container beside Tailscale's or NetBird's, with the tailnet's machines found and a certificate browsers
trust for its tailnet name, see [Over Tailscale or NetBird](#over-tailscale-or-netbird).

For a reverse proxy that terminates HTTPS, publish the backend only on loopback
(`-p 127.0.0.1:8787:8787`) or an isolated private container network. Only then omit
`--https` from the backend command; retain `--setup-code`. Do not expose the HTTP
backend to untrusted clients. See [How it is protected](#how-it-is-protected) for proxy
trust and certificate configuration.

**From the source:**

```
git clone https://github.com/qkvm/qkvm
cd qkvm
pip install .          # or, for the image:  docker build -t qkvm/qkvm .
```

The first visit walks you through four steps:

1. **Password**: choose the password of the first account, `admin`.
2. **Recovery key**: shown once. Keep it: it is the way back in if a password is forgotten.
3. **Network**: where it is reachable: this computer only, Tailscale, the local network.
   (In a container this is decided by the port mapping, `-p`, instead.)
4. **KVMs**: let qKVM find the KVMs on your network, or paste their addresses, and give
   their login; each one is checked and added.

## Using it

- **Tiles** refresh about once a second. Click one to enlarge it (the left and right arrow keys switch, `Esc` closes).
  Pictures are drawn pixel for pixel: each frame is fetched with detail to spare (for a
  normal tile, the KVM's full frame) and scaled once to exactly the screen pixels it covers,
  which keeps text sharp at any display scaling.
- **Find and filter:** the counts in the top bar (All / Online / No signal / Attention) are
  buttons, and the search box (`/`) narrows the wall by name, address or group.
- **Groups:** give a KVM a group when adding or editing it (a rack, a room, a customer). Once
  there are groups, the top bar gets a list to show one of them at a time.
- **Your own order:** an admin puts the tiles where they belong with *View > Arrange the
  tiles...*: every tile shows its place, 1, 2, 3 and so on, and is dragged to another, stepped
  one place with the arrows, or given a place by typing its number. *Save this order* keeps
  it on the server, so it is the same for every browser and every screen that shows this
  wall; `Esc` or *Cancel* leaves it as it was. A machine added later stands at the end until
  it is given a place.
- **View** (in the top bar) holds how the wall is shown: the order (as arranged, by name, by
  group, or with what needs attention first), the number of columns, how often a new picture
  is fetched, and display mode. These are each browser's own choice: a wall screen can show
  problems first while a desk keeps the arranged order.
- **Display mode** (*View > Display mode*, or `D`): the screens and nothing else, as large as
  fits, for a monitor on the wall. Move the mouse for a small bar that can rotate through
  the groups every 20 seconds; `Esc` leaves. The address gets `#display`, so a browser on a
  wall screen can be pointed straight at it. For a screen that is to stay on, make it a
  link of its own under *Settings > Tokens* (see [Scripts and wall screens](#scripts-and-wall-screens)):
  a viewer account signed in there with *Keep this browser signed in* is asked for its
  password again after 30 days, and a link is asked for nothing.
- **Find KVMs on my network** (in *Add KVM*): asks this computer's main network
  (its `/24`, or less where the network is smaller), and every Tailscale peer
  that is online, whether it is a KVM, a server's controller, a PC with Intel AMT, or a VNC
  server (on ports 5900 and 5901, by its greeting alone). It only looks, it does not log in.
  Addresses that qKVM's own computer was too busy to hear, or had no connection to ask, are
  said under the list: search again. Where most addresses answer nothing, a search of 254 takes about
  16 seconds, and longer with the machines of a tailnet.
  Before it asks anybody it shows the networks there are. The main one and the tailnets are
  ticked; the others the computer is on (a second subnet, a VPN, a virtual switch) are listed by the
  system's names for them and are yours to tick. The main one is that of a real network adapter with a
  way to the internet, never a VPN's, though the traffic may leave by it, and a virtual switch's only
  if Hyper-V has put it in the place of the computer's own card. In an LXC container (Proxmox) it is
  the network the container leaves by. Where there is none, as in a Docker container with a network
  of its own, no network is ticked, and it says so.
  **Another network** takes one that is not listed, a
  management network behind a router say, with its size: `10.0.5.0/24`. One search asks 1,024
  addresses of networks at most (a `/22`), which can take a minute, and the machines of the tailnets
  on top (256 of each at most). It says how far it has come, and *Stop* ends it with what it has
  found; after 150 seconds it ends by itself. Only private networks can be searched (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`), only by an admin, one search at a time
  (another admin may stop it, and the activity log says who did), and a search beyond the main
  network and the tailnets is a line in the activity log: who, which networks, how many found.
  What you ticked and typed is kept while the page is open and saved nowhere.
  A GL.iNet or PiKVM-style KVM reachable both ways is listed once,
  with a choice of which address the wall uses for it; a JetKVM or a server found at two
  addresses is listed at each. A KVM that is on the wall and has **moved** (a new address
  from the router, after a power cut most often) is recognised by its certificate at the
  new address and offered with *Use this address*: the tile follows it, and the password
  saved for it is not asked for again. That holds for a new address typed by hand as well,
  and only for a device that shows the certificate remembered for it: anything else at that
  address is refused and is not sent the password. A device that shows no certificate (a
  JetKVM on plain HTTP) cannot be known again that way, so there the password is typed. In a
  container the search sees the container's network, not yours, unless it is started with
  `--network host` (Linux); its Tailscale or NetBird peers it finds where it runs beside their
  container as [Over Tailscale or NetBird](#over-tailscale-or-netbird) shows, and otherwise you
  type the addresses there.
- **A KVM that answers on HTTPS only.** A Comet or a PiKVM whose plain address sends everybody on to
  HTTPS at the same host (its web server answers `http://` with a redirect) is said so when it
  is added or edited at its `http://` address, before its password goes out, and the HTTPS
  address is offered (*Use https://...*): nothing follows a redirect by itself, and never to
  another host. Its tile says the same where that is changed on the KVM later; edit its address
  to the HTTPS one, and type its password there. Until then the tile can still be given another
  name or group at its `http://` address, with *Save without checking*, where nothing about how
  it is signed in to was changed.
- **One device, one tile.** A KVM is known by the certificate it made for itself, and a
  server or a JetKVM by its own number, so the wall notices when what you are adding is on
  it already under another address. It then asks: use the new address for the tile that is
  there, or keep both. Tiles that are the same device carry a small *twice* next to their
  name, which leads to the same choice. A device reached through somebody's front door
  (Cloudflare, a proxy) cannot be told apart by its certificate, because the one it shows is
  the door's.
- **Open console** (the arrow on a tile) opens that KVM's own page in a new tab. Keyboard and
  mouse are in qKVM itself as well: enlarge the tile and press **Control** (see
  [Live view and control](#live-view-and-control)).
- **Multi-port KVMs** (GL.iNet Comet X, four computers on one KVM) get one tile with numbered
  port buttons. The lit one is the computer on screen; click another to switch. Such a KVM
  captures one computer at a time, so there is one live picture per KVM, not one per port.
  Switching takes the KVM a few seconds and also changes a monitor plugged into it. Keys and
  text from *Actions* go to the computer lit when the menu showed it, and its questions name
  that port: right before they go, qKVM asks the KVM which computer is on screen, and where it
  is another by then (switched at the KVM's own buttons, or from another browser), or the KVM
  does not say, nothing is sent and it says so. While qKVM cannot tell which port is lit (the
  port buttons are gone from the tile: its switch did not answer), no keys or text are offered
  for it. Power is the KVM's own: its board presses whatever it is wired to, whichever
  computer is on screen.
- **Actions** (the lightning button on a tile):
  - *Keyboard*: Wake screen, Ctrl+Alt+Del, Lock screen, Task Manager, Show desktop, Enter,
    Esc, Close window; *Send keys...* for any other combination; *Type text...* to type a command.
  - *Your actions*: key combinations and text you saved under Settings > Actions.
  - *Power*: Keep awake / Allow sleep (the KVM nudges the mouse); press power, hold power and
    press reset when the KVM has an ATX power board; Wake-on-LAN for the targets saved on it.
    Keep awake is not offered where a stock PiKVM's own settings switch it off; where a Comet's
    own jiggler settings do (its firmware of late), it says so, and nothing is sent.
    On a KVM with the kvmd interface (a Comet, a PiKVM) a press is done when the board has let go
    of the button (half a second; six and a half for holding it). Where the board says whether the
    computer is on, a press that must change that (a short one on a computer that is off, holding
    it on one that is on) is done when the board shows the change, which takes it some seconds;
    where the change does not come within twenty, the answer says so ("pressed, but its power
    light stays out"; or that the board has said nothing since), and nothing offers to press again. A short press on a running computer asks its system to shut down, which takes the time
    it takes: the tile shows when it is off. A reset leaves the power on, and on some machines the
    video signal too (a Comet's computer kept its signal up through its restart and its firmware's
    screens), so it is judged by the picture: done once the screen is seen to change from what it
    was just before the press (its signal goes or comes, its size changes, or a tenth of the
    picture or more changes, which a moving pointer or a clock does not). Where it is not seen
    within twenty seconds, the answer says the button was pressed and the restart not seen ("its
    screen was not seen to change"; or that it stayed dark), never that it was not carried out:
    look at the machine before pressing again. Where the screen cannot be read just before the
    press (a stock PiKVM nobody is watching, whose video is stopped), or qKVM's video is not up in
    time to compare it, the reset is done when the button is let go, and the answer says that qKVM
    did not see what became of it. So it says after every reset of a JetKVM, whose machine nobody
    looks at after the press. On a KVM with several inputs its switch is read beside the
    picture just before the press, and again after it, and a change is taken for the restart only
    while the same input is on screen: where another computer comes onto the screen, or the
    switch does not say which is on it, the answer says so ("another computer came onto its
    screen"; "its switch did not say which computer is on it"). It is the computer on screen at
    the press whose screen is judged, though the board may be wired to another: the answer names
    its input, and says so. The tile says *Power on* or *Power off* by the board; with no picture and the board
    saying off, that the computer is off or asleep (a computer asleep may put its power light
    out, and the board then says off: a real one did). Where the board says off beside a picture,
    it says *Power unknown*, and why (its footer's tooltip, and the enlarged view's *Details*):
    the board's power-LED wires are probably not connected. On a KVM with several inputs it says
    *Power unknown* alone: its board may be wired to another computer than the one on screen.
    While somebody watches such a KVM's picture,
    the wall holds the KVM's line for events anyway (it keeps the picture coming), and hears the
    board there, as the KVM's own page does, instead of asking it: a Comet's board answers one
    question at a time and tells whoever asks meanwhile that there is none, which took the buttons
    from a second wall or a script beside it. Where nobody watches the picture (the alerts look
    every fifteen seconds), and where that line has said nothing, has gone quiet or says there is
    no board (a Comet's line says so too while the board answers somebody else's questions), the
    board is asked as before, and so it is once before every press. No line is opened for the
    board alone: the sleeping PC behind a real Comet woke three times soon after one was.
  - *Fingerbot*: a GL.iNet Fingerbot paired with a Comet presses the computer's power button with
    a small arm, for a machine that has no ATX board. Where the KVM says one is paired (it says so
    on its line for events, which the wall holds while somebody watches its picture; where it has
    not said either way since qKVM started, or not for two minutes, it is asked on a line of its own
    before a press; where it said there is none, or nothing when it was asked, less than two minutes
    ago, a press is refused without asking again), *Press with Fingerbot* (half a
    second: a computer that is off comes on, a running system is asked to shut down) and *Hold
    with Fingerbot* (eight seconds, which cuts the power) are under *Power*, beside a power board's
    buttons where the KVM has both, and in a run over several machines. Each is asked first, as
    every power button is. How hard it presses is the machine's own: *Fingerbot* in its Edit box,
    *Press firmly* (the Comet's own default) or *Press lightly*; it goes into a file with the rest.
    A press is done once the Comet has said the Fingerbot took it (some two seconds after it was
    sent) and the press's own time is over after that: a real Comet answered as early for an
    eight-second press as for a short one. A second press meanwhile is refused. The Comet's "Press
    Failed" (a refusal of its own) is said as a failure; anything else that is not its yes (its own
    error, a proxy's, an answer broken off, none within eight seconds beside the press's own time)
    as "may have been done", and then the Fingerbot is left alone for as long as that press can last
    from when its answer came, or was given up on (some ten seconds for a short one, seventeen for
    the long one): a press meanwhile is refused (409 `busy`), whoever sends it, a power board's
    button on the same machine too, and its battery is not asked. The tile's footer says *Fingerbot*, or that its battery is low (below
    a quarter; asked once an hour, never during a press), and the actions' head says when that battery is low. A
    Fingerbot says nothing of the computer's power: the tile shows what follows on the screen. On a
    KVM with several inputs it presses the machine it sits on, whichever is on screen.
  - *Reboot KVM*: restarts the KVM itself.
  - *Media...* (an admin's, where the machine has virtual media): an image in its drive, see
    [Virtual media](#virtual-media).
- **Firmware with known holes** (an admin's, since 0.6.0): where the firmware a machine says it runs
  has publicly known security holes, its **Actions** box says so, with what to do before an update,
  the version to update to (one free of every hole the list knows, or word that there is none yet),
  and under *What is known* each hole with its public name and a link to the notice it is from. It is
  a note and no alert: nothing is refused or coloured for it, and the wall itself says nothing. qKVM
  compares the model and version the machine gives with a list that comes with qKVM, and asks nothing
  on the internet. The list covers GL.iNet Comets, PiKVM, JetKVM and JetKVM Mini, HPE iLO 4 to 7, Dell
  iDRAC and Intel AMT, holds the holes that matter to somebody on the same network, and is as new as
  your qKVM. So no note does not mean no hole: a version qKVM cannot read for certain (a build of your
  own, another maker's server) says nothing. What it says of a PiKVM is about PiKVM's own system. A KVM
  on another system built on it gets no note where it names a model of its own; where it names none, or
  one of PiKVM's, the note may be there, and its maker knows whether it holds. Keep an eye on the
  maker's own notices too.
- **Bulk actions:** press **Select** (or `S`) to enter select mode, tick the KVMs you want
  (*Select all* takes the ones currently shown, so filter or search first), then
  **Run action...**. You confirm against the list of machines; what can lose somebody's work
  (the power and reset buttons, a reboot, typed text, a saved action marked so) needs an
  extra tick; and each KVM reports back as it finishes, with a retry for the ones that
  failed. A run goes to a few machines at a time, or, if you say so when confirming, to one
  after the other in the order shown, with up to two minutes between them: machines switched
  on together draw their starting current together. Wake-on-LAN and switching ports are for
  one machine at a time.
- **Removing several at once:** in select mode an admin has **Remove** beside *Run action...*.
  The question names every machine that is ticked, with its address, and says what goes with
  them: their saved passwords and their history, for good. To keep a copy, export the wall
  first (*Settings > Export and import*). More than one needs the extra tick. They go together
  or not at all: if one of them was removed by somebody else meanwhile, or the disk refuses the
  change, nothing is removed, and nothing being done to them is cut off. Something being done to
  one of them at that moment does not keep it there: an action on its way may have been done (its
  sender is told so), and a live line is closed, with the keys it held let go of first, as when
  one tile is removed. One tile removed by itself goes the same way: the settings are written
  without it first, so a disk that refuses the change leaves it on the wall with nothing cut off.
- **One thing at a time per machine.** While an action is on its way to a machine, a second
  one for the same machine is refused, whoever sends it and from wherever: a power button
  pressed twice does not press harder, it undoes the first press. A power button is on its way
  for as long as the board holds it, and a press is not sent while the KVM's board says it is
  pressing one already (from the KVM's own page, say). A Comet's board says so for the first half
  second of a press only, stock kvmd's for the whole of it: a press from the Comet's own page
  and one from the wall a second later both reach the board. The board is asked before every
  press, also where its line for events is heard: a real Comet read its board for that line about
  every second and a quarter, and in two presses its line never said busy. Only the board's no is
  "not pressed": an answer that says neither (the KVM's web server answers 502, 503 or 504 while
  kvmd restarts behind it, kvmd itself 500), none within eight seconds, or one that broke off, is
  "it may have been done", and the board is then left alone for eight seconds and the button's
  hold, whoever asks (a Fingerbot on the same machine too), also through an edit of the tile to
  another address where the KVM's own certificate is pinned and shown there; a tile edited to
  another KVM, or over plain HTTP, starts afresh, and so does a restart of qKVM. A Fingerbot's press is
  on its way until the press's own time is over after the Comet's answer, and one press of the
  Fingerbot's and one of the board's on the same machine are two things, one after the other (also
  while a Fingerbot's press that got no clear answer may still be under way).
- **Settings**
  - *KVMs*: add, edit, remove; review a KVM's certificate.
  - *Actions*: your own actions. Saved text is stored encrypted and never shown again. It
    can be typed by every operator, on any machine that operator may use, and what is typed
    can be read there: a saved text is known to all of them. A password that not every
    operator should have is not something to save here.
  - *Network*: where qKVM listens, the port, HTTPS. Changes apply without restarting the program.
  - *Accounts*: who may sign in, as what, and which KVMs they see (see [Accounts](#accounts)).
  - *Alerts*: be told when a KVM goes offline or loses its picture (see [Alerts](#alerts)).
  - *Security*: change your password, two-factor sign-in, the recovery key, sign out your
    other browsers.
  - *Updates*: the running version, checking for a newer one and installing it.
  - *Activity*: who signed in, who changed what, who sent which action (never what was typed),
    who looked at which machine; to search, to narrow down to a kind, a machine, an account and
    a time, and to download (see [Activity log](#activity-log)).
  - *About*: version, website, source and licence.
- **Fullscreen** (`F`) and the **colours** (light, dark, or as the system has them) are each
  a button of their own in the top bar, next to Settings.
- **Your account** (the person at the right end of the top bar) says who is signed in and
  as what, and holds your password and second step, and **Sign out**.

Text is typed with a US keyboard layout. On a computer set to another layout, letters and
digits arrive as written but some symbols do not. (A VNC server is sent the characters
themselves, and its own layout decides: see [VNC servers](#vnc-servers); a server whose console
is OpenBMC's is sent a US keyboard's keys, Shift with them where needed. A JetKVM says which
layout its computer uses, and text is typed in that one: see [JetKVM](#jetkvm).) The keys of the
live view are places on the keyboard, whatever the layout.

### Open in

A machine that is also reached by a remote desktop tool can carry a link to it, so that the
team opens it there from the wall. An admin sets them with *Open in...* in the tile's menu (the
lightning button); operators and admins see them in that menu, viewers do not:

- **MeshCentral**: the address of the machine's page on your MeshCentral, as its browser shows
  it (`https://` only). It opens in a new tab, where MeshCentral asks for its own sign-in.
- **RustDesk**: the machine's RustDesk ID, as the RustDesk app shows it. The link opens the
  RustDesk app on your computer at that ID (`rustdesk://connection/new/<ID>`), where it asks
  for the machine's password.
- **Remote Desktop**: the machine's host name or address (an IPv6 address without a zone, the
  `%` and the name of an interface after it, which names an interface of the computer that reads it), with a port where it is not 3389. The
  menu gives a small `.rdp` file to open with Windows' Remote Desktop (or another client that
  reads one), holding that host and nothing else: the client asks for the account and password.

They are plain links. No password, key or login token is kept for them or put in them (a
MeshCentral address with a user name, a password or a `login=` token in it is refused), and the
wall fetches nothing from them, nor checks that anything answers there. Each is checked as it
is typed (one line, its own characters, a length) and again wherever it is read, so a hand
edit of the settings or a file to import cannot put anything else into a link or a line into
an `.rdp` file. As a tile's console link, a MeshCentral link is not offered on a page looked at
under the same host name, where a browser would hand that page the sign-in to qKVM. They go
into an export with the machine and come back with an import. A change is in the activity log
(`open_in_changed`).

### A KVM that asks for a two-factor code

A PiKVM can ask for a code from an authenticator app with every sign-in, and so can a KVM whose
software is made from PiKVM's. It never says that it does: a sign-in without the code is refused
as a wrong password is. So you say it: tick *This KVM asks for a two-factor code* when you add or
edit the KVM, and type the code its app shows. From then on qKVM never sends the password alone.

- **The code is used once and not kept.** It goes to the KVM right behind the password, and is
  in no file, no log and no export. The key the codes are made from is never asked for: kept
  beside the password, it would be a second password and no second step.
- **When a code is needed again.** The KVM gives qKVM a session for the code, which qKVM keeps in
  its memory only. The KVM ends it when it or its software is restarted; when its own time
  limit for a session runs out (PiKVM has none unless you set one); and when somebody signs out on the
  KVM's own page **as the same user**, which on a PiKVM ends every session of that user. qKVM forgets
  it when qKVM is restarted or [locked](#how-it-is-protected), when the KVM is taken off the wall,
  and when its address, user name, password or certificate is changed. Another name or group asks
  for nothing.
- **A session that qKVM forgets stays open at the KVM.** qKVM does not sign out there: on a PiKVM
  that would end every session of the same user, also those of people at its own page. Nobody has
  the forgotten session any more, and it is over as the KVM ends any other (see above). To end it at
  once, sign out on the KVM's own page as the user that qKVM signs in as.
- **How it looks.** The tile says *Needs a code*, in the colour of a KVM that is in use elsewhere:
  the KVM is there, and nothing is wrong with it. Meanwhile qKVM asks it only whether it is still
  there, with no password, so a KVM that needs a code locks nobody out. An [alert](#alerts) says
  "needs a two-factor code", by the switches for a rejected login.
- **Who may type it.** Any operator or admin who has the KVM: *Type the code* on its tile or in
  the enlarged view. One person's code signs in the whole wall, and nobody else is asked. A
  viewer, a wall screen and a script's token see that a code is needed and cannot answer. The
  activity log says who signed the wall in to which KVM, and whose code went out and was not taken,
  whatever the KVM made of it; never the code.
- **A code that is not taken.** The KVM does not say why: the code may have run out, the KVM's
  clock may be wrong (codes go by it), or the saved password may not be right any more. After five
  that were not taken within ten minutes qKVM sends no more to that KVM for a while, whoever types
  them, so that a KVM that counts wrong sign-ins does not lock qKVM out. A right code in between
  does not clear them, as it clears nothing on a GL.iNet KVM: they are over after ten minutes. A
  lockout the KVM itself tells of is waited out. Both go by the KVM's address (host and port), and
  the five come along when the address of its tile is changed. A KVM that is on the wall by two
  addresses has five codes for each of them, so ten wrong ones reach it, which is what a GL.iNet KVM
  locks qKVM out after: type its codes on one of the two. The counts are kept in memory only, and
  begin anew when qKVM is restarted.
- **Give qKVM a user of its own** on the PiKVM (in its terminal: `kvmd-htpasswd add qkvm`). Then
  somebody who signs out there as `admin` does not sign qKVM out.
- A GL.iNet KVM set to have each sign-in approved on its own screen is another thing, and
  cannot be used by qKVM while that is on.

## Live view and control

Beside the tiles, which ask for a picture about once a second, qKVM offers one machine live:
one connection per viewer that carries the machine's picture down as it comes and a keyboard
and a mouse up, key by key. A program that speaks it (the page's enlarged view; the qKVM
desktop program) opens it in two steps: it asks `POST /api/v1/devices/{id}/live`
for a pass, a call like every other, signed in and with the `X-QKVM: 1` header, and gets
`{"v": 2, "ticket": "..."}`, a pass good for half a minute and for one line; then it opens a
WebSocket at the same address, which carries no cookie, and shows the pass in its first message.
`GET /api/v1/wall` says `"live": 2` of a qKVM that has this; a program that speaks another form
of it asks for none. A line whose first message is not a pass this qKVM gave for that machine
is closed with a word (`no_pass`), and so is one whose pass was used before or has run out.
A line, and a pass, are for the machine the tile is at when they are made: an edit of the
tile ends the line (`gone`), and a pass given before it opens none. Since 0.4.0 the pass can
be asked for with the machine's `target` (`POST .../live?target=...`), as the view that opens
the line shows it, and is refused (409 `machine_changed`) where the tile is at another machine
by then; the page asks so, and shows the wall anew.

**In the page.** Enlarging a tile opens the machine's line, where it has one: the stills give
way once the first live picture is drawn, and come back when the line ends. **Control** (or
the key `C`) takes its keyboard and mouse; the right Ctrl by itself gives them back. Where
somebody else has them, the button says who (*Controlled by olga*); to an admin it offers
**Take over from olga**, which asks first, naming them. Whoever loses them is told why at the
edge of the page: *admin took over this machine's keyboard and mouse*, or *Given back after 15
minutes without input*.

In the enlarged view, **Control** is a toggle: highlighted while you hold the keyboard and mouse.
It sits beside **Actions** in a header that matches the home page height. Turning Control on
opens a compact input row beneath the header, with keyboard, shortcuts and relative mouse.
Click Control again, or press Right Ctrl by itself, to release control and close that row.
The video stays in place. A thin bottom status strip always shows stream information and control state.
**Keyboard** opens a floating panel near the bottom. Drag its title bar to move it, or drag its
bottom-right handle to resize it. Both handles also accept arrow keys when focused. **Reset position**
returns it to the bottom; closing it leaves Control active. The panel stays inside the browser
when its size changes. It provides letters, numbers, function and navigation
keys for mouse or touch input. Shift, Ctrl, Alt and Win apply to the next key only; they are not held
on the remote machine between clicks. **Type text** briefly releases this page's live control after confirmation, waits for acknowledgement, types through the normal action channel, then requests control again. A missing acknowledgement or another session holding control blocks the text. Closing the keyboard, losing page focus or releasing control
clears those modifiers. The labels use US key positions; the remote machine's keyboard layout
determines the resulting text. **Details** in the status strip opens device information, stream statistics, history graphs and permitted recent activity together.

**The size of the picture**, in the status strip: **Fit** (the default: the whole picture in the
view) or 50, 75, 100, 125, 140 or 200 %, so many pixels of your screen to each of the machine's
(100 % is one to one, sharp whatever your system's scaling or the browser's zoom; at a fixed size
the page asks for the machine's whole picture). Smaller than the view, the picture sits in its
middle; larger, it scrolls: by its scroll bars and the wheel, or by dragging it while you only
watch. While you hold the keyboard and mouse, every key, click, drag and turn of the wheel is the
machine's as before, and the scroll bars move the picture; a click lands on the machine's pixel
it was made on at every size, in fullscreen and with the row of keys shown (with **Relative
mouse**, give the pointer back with Esc to reach the scroll bars). The size has no key of its
own, so that none is taken from the machine. Your browser keeps the size for each machine, a wall
screen's too; another browser starts at Fit.

**Who may.** Whoever may see the machine may watch it: a viewer, a wall screen opened with its
display link, a token for scripts. Taking its keyboard and mouse takes an operator or an admin,
in person or by a token with that role. One connection holds a machine's keyboard and mouse at
a time: a second one that asks is refused (`taken`, with `by`, the name of whoever has them), and
so is an action from the page while somebody holds them (`409 busy`, which says who as well), and
the other way round.

**Taking over.** An admin, in person, may take a machine's keyboard and mouse from whoever holds
them: another admin, an operator, a script's token. Never an operator, never a token (no token is
an admin), never a wall screen (which only looks). Whoever held them loses them as a line loses
them for any reason: everything they had down is let go of, and nothing more of theirs goes out
(what was still waiting on its way goes nowhere, and a word already sent is let go of again
before the admin's first word), and they are told who took them (`control`, `on: false`, `taken`, with `by`). Their line goes on showing
the machine. An admin's action from the wall (a power button, keys, text) does
not take over by itself: it is refused with the holder's name, and the answer says that an admin
can take them over in the live view, where it is done on purpose, after a question.

**Given back by themselves.** Keyboard and mouse are given back after **15 minutes without input**
from whoever holds them (no key, no button, no turn of the wheel, no move of the pointer): what
they had down is let go of, they are told why (`idle`), and the line goes on showing the machine.
Control takes them again.

**One hand at a time.** Whoever gets keyboard and mouse next (after a take-over, a giving back,
or a line that lost them) sends nothing to the machine until whatever the one before had down
has been let go of, and whatever of theirs was still on its way is through (what they gave back
goes, while they may still act; what was taken from them goes nowhere) and what it put down is
let go of again, for 16 seconds at the most: a key of the new holder's never lands beside a Ctrl the one before still had down. An
action from the page, and switching a PC's Intel AMT KVM, wait for the same; one whose tile is
changed or taken off the wall meanwhile sends nothing, and says so (409 `conflict`). A tile
changed or taken off the wall waits for that letting go before its connection is closed.

A line ends when the sign-in it was
opened from ends (signing out, being signed out everywhere, an account removed, suspended or
limited to other machines, a token taken back) and when the machine is edited, taken off the
wall or the wall locks itself; what the line had down on the machine is let go of then, as it
is when a line is cut or given back. What is still waiting on its way at that moment (the
reports queued for a JetKVM, a key waiting up to ten seconds for a PC's next AMT session or for
a Proxmox console) goes nowhere, a word already sent is let go of again as soon as it lands,
and nothing more of that line's goes to the machine. A line closed or given back by whoever
held it lets what it said before go on, for as long as they may still act on the machine. qKVM asks a line every five
seconds whether it is there (a WebSocket ping, which a browser and every library answer by
themselves); one that has answered none of three is gone, and so is one that takes nothing off
the line for ten seconds, or is not reading what it is told, or sends pings by the dozen a second,
more than two thousand other frames a second, or a message in more than sixteen pieces: what it
had down is let go of either way. Where the connection to the machine itself has ended by then
(a VNC server, a PC with Intel AMT, a Proxmox console, an OpenBMC server), the next one lets go
of it before anything else. One account (a token, a wall screen) has 32 lines open at the
most, the passes it was given and has not used counted with them. A pass is
redeemed from the address it was given to. While a line holds a machine's keyboard and mouse,
an action from the page for that machine is refused (`409 busy`), for whoever holds them too:
text is typed over the line, or after the keyboard is given back.

**What is logged.** The activity log says who opened a machine's live view, and when it ended
and after how long (`live_opened`, `live_closed` with `seconds` and `why`: `closed` where its viewer
ended it, else the reason, such as `gone`); who took a machine's keyboard and mouse, and when
they were given back or taken away, and why: a take-over as two lines, the holder's (`why`
"taken", `by` the admin) and the admin's (`from` the holder); a giving back for want of input
with `why` "idle" and `minutes`. Never a key, never where the pointer was. An account's (a
token's, a wall screen's) live views write 120 entries an hour into the log at the most: the
next one after that says how many were left out (`unsaid`), so that a script opening lines in a
loop cannot push out of the log what was done before (see [Activity log](#activity-log)).

**What each kind of machine gives:**

| Machine | Picture | Keyboard and mouse |
|---|---|---|
| A KVM with the `kvmd` interface that has its H.264 line (`/api/media/ws`: stock PiKVM, and a GL.iNet Comet on a recent GLKVM firmware, tried on a real one) | its H.264 stream, passed on as it comes, one connection to the KVM shared by every viewer that can show it; every key frame carries the stream's parameter sets (a KVM that sent them once only has them put back before each key frame); a stream whose parameter sets say a picture larger than qKVM shows any (40 million pixels, 16384 a side) or cannot be read is not passed on, and its viewers get the pictures one by one instead | yes, on its line for events |
| A KVM with the `kvmd` interface without that line, and a viewer that shows JPEG alone | JPEG pictures asked one after the other, as fast as the fastest viewer asks and never more than the KVM gives (30 a second at most), only those that changed | yes; the pointer by steps where the KVM's mouse is set to relative (see below) |
| JetKVM | JPEG made of the frames qKVM decodes anyway; its H.264 is not passed on (see Limits) | yes |
| A server whose controller is AMI MegaRAC (see [Servers](#servers)) | JPEG of its screen, each time the screen changes | yes, as the console's own USB keyboard and mouse reports; the pointer goes as an absolute place where the server's mouse is absolute (what these boards are by default), the back and forward buttons have no bit there |
| A server whose controller runs OpenBMC (see [Servers](#servers)) | JPEG of its screen, each time the screen changes | yes, as RFB's key and pointer events over the console the screen comes on, which OpenBMC turns into the server's USB keyboard and mouse; they wait about a second after the console opens, which OpenBMC takes nothing in; the back and forward buttons have none there; not tried on a real controller |
| A PC with Intel AMT whose KVM qKVM may use (see [Intel AMT](#intel-amt)) | JPEG of its screen, each time the screen changes, at the pace the viewer asks for | yes, as the KVM's own key and pointer events; the back and forward buttons have none there |
| A virtual machine on Proxmox VE, while it runs (see [Proxmox and virtual machines](#proxmox-and-virtual-machines)) | JPEG of its screen, each time the screen changes, at the pace the viewer asks for; the tile's console and the line's are one | yes, as RFB's key and pointer events through its console; the back and forward buttons have none there |
| A VNC server (see [VNC servers](#vnc-servers)) | JPEG of its screen, each time the screen changes, at the pace the viewer asks for; the tile's connection and the line's are one | yes, as RFB's key and pointer events; the back and forward buttons have none there; a server set to view only takes them and does nothing with them, which qKVM cannot see |

**The pointer.** A KVM with the `kvmd` interface moves its computer's pointer the way its mouse
is set on the KVM (its own settings): to a place (absolute, stock kvmd's default) or by steps
(relative), and drops a move of the other kind; a real Comet set to relative never moved its
pointer to a place the page sent. The line says which (`pointer` in its `state` message), and
the page follows it: where the mouse moves by steps only, the bar says so, and that the mouse
can be set to absolute on the KVM's own page (a Comet on GL.iNet's newer firmware was found set
to relative, and moved its pointer only by steps), and a click on the
picture hands the pointer to the machine (the browser's pointer lock; Esc gives it back), as
the KVM's own page does it, and that click is no click on the machine; where it takes places
only, *Relative mouse* is not offered. A JetKVM, a PC with Intel AMT, a virtual machine, a VNC
server and an OpenBMC console take both. With the pointer handed over, the computer moves it by its own settings (Windows speeds a
fast move up), so it goes where the computer puts it, which the picture shows.

The messages of the line, for whoever writes a program that speaks it. Text messages are JSON
with a field `t`. From the program: `hello` (`v: 2`, `ticket`, `video`: the codecs it can show,
of `h264` and `jpeg`, `max_w`, `max_fps`), `shape` (`max_w`, `max_fps`), `key_frame` (a frame was
lost: send a key frame; of JPEG the last picture is sent again, once in half a second at the
most), `control` (`on`; and to take them over from whoever holds them, as an admin in person
may, `take`: true, with `from`: the opaque `from` reference of the refusal that this live line
received, after confirmation naming its `by` display name. The reference identifies one grant
of control, not an account name: another session or a release and reacquisition invalidates it,
even for the same account. A stale or missing confirmation is refused `taken` with the current
`by` and `from`; ask the person again, never retry takeover automatically. Older clients may
send the observed `by` name only while that same live line's observed grant remains unchanged.
These checks do not grant permission: only a currently authorized administrator may take over,
and permission and the grant are checked again after the device connection opens. Where nobody
holds control it is an ordinary asking; sixty takings and givings back a minute of one account, on all its lines
together, and a line that asks more ends with `bye flooding`),
`k` (`u`: a key by its USB HID usage on page 7, 4 to 0xE7, but 0x66, the keyboard's Power key,
which is dropped unsent: a machine's power is under Power, asked first; `d`:
down), `m` (`x`, `y`: the pointer, 0 to 32767 over the picture), `mr` (`dx`, `dy`), `mb` (`b`: a
button 1 to 5, left, right, middle, back, forward; `d`), `mw` (`dx`, `dy`: turns of the wheel,
up and right positive, 16 at the most in one message), `up` (let go of everything). From the server: `video` (`codec`, `w`,
`h`: what follows; sent before the first picture and whenever it changes, and a key frame
follows it), `state` (as in `/api/v1/status`, when it changes; with `pointer`, how the machine's
pointer is moved, where that is known: `absolute`, to a place with `m`; `relative`, by steps with
`mr`; `both`), `control` (`on`; and when
refused `code` and `message`, with `by`, the name of who has them, where somebody has: one
answer to each asking, in order, within a minute (the way in to a machine can take that long: a
JetKVM connected anew some forty-seven seconds; not made by then, `timeout`), so wait a little
longer than that before giving up on it, and `on: false` with a code by itself when keyboard and mouse
were taken away: `taken` with `by` (an admin took them over), `idle` (15 minutes without
input), `not_allowed`, `dropped`, `in_use`), `bye` (`code`, `message`: why the line is about to close). Pictures are binary messages: 16 bytes of header (byte 0 the kind, 1 for one
H.264 access unit in Annex B form, 2 for one JPEG; byte 1 the flags, bit 0 a key frame; bytes
2 and 3 zero; bytes 4 to 7 a counter that goes up by one for each picture the machine gave,
little-endian; bytes 8 to 15 when qKVM got it, in microseconds of a clock that only goes
forward), then the picture. A viewer that falls behind is not waited for: it is brought
forward to the next key frame, and sees that as a jump in the counter. Keys and the mouse are
taken only from the connection that holds them, and only after the server has said so.

## Virtual media

An image in a machine's drive, and the machine started from it: an installer, a rescue system, a
firmware tool. *Actions > Media...* is an admin's, in person: whoever mounts an image on a
machine and starts it from that is root on it (see [Accounts](#accounts)). The box lists the
images, says what is in the drive and who put it there from qKVM, and mounts, unmounts, uploads
and deletes. Each of those asks first, naming the machine and the image; the request carries
both, and the machine the box listed, and nothing is done where the machine is called otherwise
by then, the image is no longer listed, or the tile's machine is no longer the one listed (its
tile edited to another address, or another machine, while the box was open: the box then
closes, and opened again lists the machine the tile is at now; an upload asks for the list
again first, and sends nothing of the image then). Each is in the activity log with the account, the machine and the image, and with
the image's SHA-256 where qKVM carried it there. The tile says what is in the drive
(`CD: debian-13.iso`, `Flash: ...`), to everybody who sees it.

| Machine | Its images | Mounted as | Started from it |
|---|---|---|---|
| A KVM with the kvmd interface (a GL.iNet Comet, a PiKVM), with its drive switched on in its own settings | on the KVM's own storage; uploaded through qKVM | a CD-ROM drive (read-only) or a USB flash drive (read-only, or writable where that is chosen) | the KVM is no firmware: pick its drive in the machine's boot menu. *Restart it now*, where it has a power board, presses its reset button (its power button only where the machine is known to be off) |
| A JetKVM | on its own storage; uploaded through qKVM | a CD-ROM drive or a disk, both read-only (its drive has no other way) | as a KVM above, with its ATX extension switched on |
| A virtual machine on Proxmox | on Proxmox's storages | its CD-ROM drive, read-only | once, or until it is unmounted: see [Proxmox and virtual machines](#proxmox-and-virtual-machines) |
| A server (its controller's Redfish; AMI's MegaRAC first) | ISO images in a folder an admin names on the computer qKVM runs on (*Settings > Server images*); the controller reads the one mounted from qKVM | its virtual CD-ROM drive, read-only | once, or until it is unmounted (the controller's "Cd" boot override), restarted or switched on now; where the controller allows no such override, *Restart it now* restarts it, for its firmware to find the drive |

- **Uploads** carry an image from the browser to a KVM's own storage through qKVM, up to 16 GB:
  a piece at a time as it comes, hashed (SHA-256) on its way, and kept nowhere on the wall (no
  file, and no more of it in memory than a piece or two, however large the image). The box says
  how far it has come. Closing the box stops it; one that is stopped, cut off, or that sends
  nothing for a minute leaves nothing on the KVM: kvmd removes what was written
  (`remove_incomplete`), and qKVM removes what it may have left. Nor does an upload go on for an
  account that may no longer send it (asked every five seconds). An image of that name already
  on the KVM is not written over, nor one larger than the space free there. An image's name is
  of letters, digits, spaces and `. _ + - ( ) [ ] ~ ,`, and neither begins nor ends with a space
  or a dot.
- **Read-only unless it is chosen.** A CD-ROM drive is always read-only. A USB flash drive is
  read-only unless *USB flash drive, writable* is chosen; then the machine can change and delete
  what is on the image, and the question says so. A KVM that mounts it otherwise than it was
  asked (writable where read-only was asked) has it taken out again at once, and the box says so.
- **What a KVM's CD-ROM drive reads.** The drive of a kvmd KVM and of a JetKVM is Linux's USB
  gadget. As a CD-ROM drive it takes an image of 614,400 bytes at least (300 sectors of 2,048
  bytes: a smaller one is refused before the KVM is asked), and gives the machine only the first
  2.36 GB of a larger image, which the kernel says in its log alone: the question says so where
  the image is larger, and a Windows image is. As a USB flash drive (a JetKVM: as a disk) it is
  read whole; whether a machine starts from an image there is the image's to say (a hybrid one,
  as most Linux images are, does).
- **When *Restart it now* presses the power button.** On a KVM it does so only where the machine is
  known to be off: the KVM says that the power light is out and that there is no picture, and that
  light is wired. It is not where every look for ten seconds found it out beside a picture; qKVM
  remembers that until a look finds the light on, until it is started again, or until the address of
  the tile is changed. On a KVM with several inputs it never presses it: the power board may be wired
  to another computer than the one on screen. Everywhere else it presses reset, which does nothing to
  a machine that is off, and the answer says so where it was not known whether the machine was on. A
  lit disk light is a machine that is on (not on a Comet, whose own word decides). A JetKVM that has
  a signal it cannot show does not say that there is no picture. The KVM is asked for the picture and
  the lights right before the press. One case is left: a machine whose power light is not wired, whose
  screen is dark, and whose picture qKVM has not seen for as long as those ten seconds since it was
  started, or since the address of the tile was changed. It looks as if it were off while it runs, and
  its power button shuts it down. Leave *Restart it now* unticked for it.
- **One image at a time.** A KVM's drive holds one image: unmount it before the next. One upload
  at a time to a KVM, while its keys and its power buttons are free.
- **Nothing is fetched from an address.** qKVM never has a KVM fetch an image from an address
  (kvmd's `write_remote`, and its images by address), which would make it a way into the network
  it stands in; nor reads an image back off it, nor switches its drive on or off (some machines
  cannot have a drive and a keyboard on one USB port: that is the owner's to switch, at the KVM),
  nor uses GL.iNet's File Sharing or its partition routes, some of which change things on a
  plain GET. While File Sharing is on, or the drive is offline or busy, nothing is changed, and
  the box says why. A drive that is offline is not ready: a Comet on GL.iNet's newer firmware
  said so while the machine behind it was starting, so try again once it has started.
- **Delete images after use.** They stay on the KVM's own storage, readable to anyone with its
  own password (kvmd can hand one back), and an unattended-install file in one holds passwords.
- **A JetKVM** is asked over the connection the wall holds to it, which is only ever to the JetKVM
  the tile was added for (see [JetKVM](#jetkvm)); an upload's bytes go on a connection of their
  own, after the JetKVM that answers at the address was asked again which it is, under the
  session they go with (another one there is sent none of the image, and what was opened for
  it is taken off again). A change of its drive between CD-ROM and disk binds its whole USB
  device anew, and its keyboard and mouse drop for a moment: the box says so first, and a mount
  or an unmount waits while somebody else has its keyboard and mouse over a live line (409
  `busy`, with `by`). A part of an upload cut off earlier is listed as such, to delete: an
  upload of that name is not added to it. It is never asked to mount an image from an address
  (`mountWithHTTP`, `checkMountUrl`); one mounted so at its own page is said as "an image from
  an address", without the address, which may hold a password.
- **A server reads its image from qKVM.** Its controller is handed an address made for that one
  mount, `<the wall's address as servers reach it>/media/<token>/<name>` (the token 256 random
  bits, in the path: some controllers refuse an address with `?` or `&`), and reads the image
  from it a piece at a time for as long as it is mounted, as the server reads its drive: keep
  qKVM running until it is unmounted. That address answers the controller's own address alone
  (the one its tile has, or what its name stands for at the mount; a NAT between the two, or a
  reverse proxy that is not named with `--trusted-proxy`, and it answers nothing), GET and HEAD
  with a range, and only the file that was mounted: one changed, moved or replaced in the folder
  since is served no more. Over HTTPS it comes with a user and a password made for that mount as
  well, which every read has to bring. It ends when the image is unmounted from qKVM; when a
  look finds the drive empty, or another image in it (two minutes after the mount at the
  earliest); when the tile is removed or its address changed; and when qKVM stops. After a
  restart of qKVM the drive still holds an address that answers nothing: the box says so, and
  the image is unmounted and mounted again. The address is the controller's alone: it is in no
  log, and on no page; where a controller says it back (in a refusal, or as the name of what is
  in its drive), the address, its token, and the mount's user and password are said as
  "(hidden)". Every other request under `/media/` is answered with nothing.
- **The folder and the address** are an admin's, in *Settings > Server images*: the ISO images
  directly in the folder (files of their own, not links, by names as for an upload), nothing
  written there; and the wall's address as the servers' controllers reach it (`http://` or
  `https://`, a host, a port), which, left empty, is where qKVM listens on the network (none
  where it listens on this computer alone, the default: *Settings > Network*). A name there has
  to be in `allowed_hosts`, as for any request; started with `--allow-from`, the controllers'
  addresses have to be among those named. In a container, the folder is one mounted into it.
- **AMI's controllers** (MegaRAC) show their virtual CD-ROM drive only once their remote media
  is switched on: a mount switches it on (`AMIVirtualMedia.EnableRMedia`, a setting of the
  controller's, which stays on, and the answer says so); one that keeps it off is said so.
  Which kinds of transfer a drive takes is read from what the controller says (the drive's own
  list, or the description of its InsertMedia); where it says none, an AMI drive is taken to
  take HTTPS alone, and over plain HTTP it is refused before anything is sent. Its answer is a
  task, followed for two minutes. Another controller is given the image over HTTP or HTTPS, as
  the wall is reached.
- **On the AMI boards tried**, the image went over plain HTTP alone, and from port 80, whatever
  port its address named (every HTTPS address was refused as of the wrong form). For them, name
  an `http://` address without a port in *Settings > Server images*, and forward port 80 of it
  to the port qKVM listens on, in a way that keeps the controller's own address (the image is
  served to that address alone), for instance on Linux:
  `iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8787`. A wall in Docker
  on Linux can publish port 80 to its own port as well (`-p 80:8787` beside `-p 8787:8787`), which
  keeps the controller's address; Docker Desktop (Windows, macOS) hands the reads in from an address
  of its own, which the image is not served to. A mount that fails on such a board with an address
  on another port says so.
- **A mount is bound to the controller it was made on**: the certificate qKVM checked, and the
  numbers the server and its controller give for themselves. A tile changed to another address,
  kind, certificate check or controller, a certificate trusted anew, or a tile removed ends it at
  once, and a mount under way then hands out nothing. Where nothing was known of the controller
  when it was mounted (no certificate checked, no numbers), it cannot be told from another one at
  its address: the first time it is known, the mount ends, and the image is mounted again.
- **Starting a server from it** goes the way of *Start into BIOS setup* (see [Servers](#servers)),
  with the "Cd" boot override, for its next start ("Once") or for every start until it is
  unmounted ("Continuous"): another tool's override is not replaced, and where the override may
  be set every answer says whether it is. The one set from qKVM is cleared again at the unmount,
  where it still shows (after a restart of qKVM it is said, and left as it is). Another image in
  its drive (put there at the controller's own page) is said by its name, never its address, and
  a mount waits for it to be unmounted.
- **A controller rarely checks a certificate** (Redfish's own default is not to), and the wall's
  is as a rule its own: on a network you do not trust, an image read over it could be changed on
  its way. Mount over the management network, and where it matters check the image at the
  server (an installer's own check of its media).
- **What is mounted** is heard on a kvmd KVM's line for events while somebody watches its picture
  (kvmd's `msd` event: a change made at the KVM's own page shows at once), and asked every 30
  seconds otherwise. Who mounted it from qKVM, and the hashes of what it carried there, are kept
  while qKVM runs: after a restart the tile still says what is in the drive, without who put it
  there; and a hash is said of an image only while its size and its time on the KVM are still
  those it was carried with.

## Accounts

The first account is an admin called `admin`. Admins add more under *Settings > Accounts*,
each with its own name, password and role:

| Role | Sees the wall | Runs actions (keys, text, power, ports, reboot) | Settings, KVMs, accounts, updates, activity log |
|---|---|---|---|
| Viewer | yes | no | no |
| Operator | yes | yes | no |
| Admin | yes | yes | yes |

- An operator or viewer can be limited to some of the KVMs: to whole groups, to single
  machines, or both. A group counts as whatever is in it on the day, so a machine added to
  the lab next month belongs to whoever has the lab without anybody ticking it. The other
  machines do not exist for that account: not on the wall, not in the status, not by
  guessing their address.
- An account can be **suspended**: it cannot sign in until an admin lifts that, and is
  signed out at once wherever it was. Its password, role, limits and second step are kept.
  For somebody who is away, or whose access is in question; removing the account would lose
  all of that, and changing its password would say something that did not happen.
- With one account, signing in asks for the password only. With several, it asks for the
  user name too.
- Everyone can change their own password (*Settings > Security*), which asks for the
  current one. An admin can set a new one for somebody else, which signs that account out
  everywhere; their own they change like everybody, where the current one is asked for.
- The only admin cannot be removed or demoted, and nobody can change their own role or
  suspend themselves. An admin who is suspended does not count as one to fall back on.
- *Sign out everywhere* (in an account's *Edit*) ends every session of that account at once
  and changes nothing else about it: for a laptop left on a train.
- An admin may take a machine's keyboard and mouse over from whoever holds them in its live
  view, after a question that names them; an operator never takes them from anybody (see
  [Live view and control](#live-view-and-control)).
- **Virtual media** (an image in a machine's drive, and the machine started from it) is a right
  of its own, and an admin's, in person: whoever mounts an installer or a rescue system on a
  machine and starts it from that is root on it. Operators run power buttons and type; they
  do not mount images. A token never does, of any role.
- The page hides what an account may not use, but the rule is enforced on the server:
  every request is checked against the role, and anything not explicitly opened to
  viewers or operators takes an admin.
- The activity log records the account behind every sign-in, change and action.

### Two-factor sign-in

Anyone can add a second step to their own account under *Settings > Security*: signing in
then asks for the password and for a 6-digit code from an authenticator app (Google
Authenticator, Microsoft Authenticator, 1Password, Aegis and so on). Setting it up shows a
QR code to scan (and the same key as text); a code works once.

- **It can be required.** *Settings > Accounts > Two-factor sign-in: required of* admins, of
  admins and operators, or of everybody. An account under the rule that has not set it up
  signs in with its password and lands on one page, which sets it up; until that is done it
  sees no screen and can do nothing else. Whoever makes the rule has to have it switched on
  for their own account first.
- **One-time codes for when the phone is not at hand.** Switching the second step on hands
  out ten codes, shown once: each signs you in a single time in place of a code from the
  app (*No phone at hand?* on the sign-in page). *Settings > Security* says how many are left
  and makes ten new ones, which ends the old. qKVM keeps only what it needs to recognise
  them, under the same key as the saved passwords, and a sign-in with one is marked as such
  in the activity log.
- **Wrong codes hold the account, not only the address.** After five of them, from wherever
  they came, the second step of that account is refused for 30 seconds, doubling up to 15
  minutes. Only somebody who has the password ever finds that out.
- If the phone is lost and the codes with it, an admin can take the second step off that
  account under *Accounts*; under a rule that requires it, the next sign-in sets it up anew.
  If it was the only admin's phone, run `qkvm --disable-2fa NAME` on the computer qKVM runs
  on.

### Sign in with an identity provider

A team that signs in to everything in one place (Microsoft Entra ID, Google Workspace,
Authentik, Keycloak, anything that speaks OpenID Connect) signs in to the wall there too, and
the provider's groups say who may do what. It is part of qKVM like everything else, free.

*Settings > Accounts > Identity provider > Set up*:

- **Redirect URI**, shown in the box: this wall's address as you are looking at it, followed by
  `/api/v1/oidc/callback`. Enter it at the provider. Open the settings at the address your
  team uses (`https://kvm.example.org`): sign-ins begin and end there, and the button tells
  whoever presses it at another address where to go.
- **Issuer**: the provider's address, exactly as it says it of itself. qKVM reads
  `<issuer>/.well-known/openid-configuration` and the provider's keys when you save, and says
  so where the provider cannot be asked, or calls itself otherwise (a slash at the end counts).
- **Client ID** and **client secret**: what the provider gave qKVM as an application. The secret
  is stored encrypted with the saved passwords and never shown again. It goes to that issuer and
  that client ID and to no other: change either, and it is asked for again.
- **Scopes**: `openid profile email`, and what else the provider needs to send the groups.
- **Groups claim**: where the provider puts a person's groups, `groups` as it comes (`roles` for
  Entra's app roles; a path such as `realm_access.roles` works too). Empty: none is read.
- **Groups and the role each gives**, written exactly as the provider sends them (a group whose
  name differs in case is another group). Somebody in several gets the highest of them.
- **Who else may sign in**: nobody but those in a group above, as it comes; or anybody else the
  provider signs in, as a viewer, an operator or an admin. That is anybody who can have an
  account there: with a provider that lets people sign up, set the email domain too (the box
  says so). From Google, which signs in any Google account there is, it is refused without one.
  It is for those in none of the groups above: somebody in one of them gets the role of their
  groups, whether it is lower than this one or higher.
- **Email domain**: only people whose address at that domain the provider says is verified
  (`email_verified`), for Google, which sends no groups. Where a provider says the domain of
  the account itself (`hd`, Google's word for a Workspace account), that has to be it too; from
  Google it has to be said.
- **May be a private address**: the provider is on your own network. As for alerts (see
  [What leaves the wall, and what never does](#what-leaves-the-wall-and-what-never-does)), this
  computer, its own addresses and link-local addresses never are, and no proxy is used.

The provider is spoken to over HTTPS only. Its certificate is checked against the list the HTTP
library ships with, or the one `SSL_CERT_FILE` names (for a company's own authority).

How it goes:

- The sign-in page shows *Sign in with* and the name you gave, above the password. The wall's own
  passwords keep working beside it: they are the way in when the provider is down. qKVM keeps
  one such admin: the last admin who signs in here cannot be removed, demoted or suspended,
  not even by an admin of the provider's.
- The first sign-in makes the account, named after the person's verified email (or their user
  name, or name), and known by the provider's own number for them (`sub`) with the issuer. A name
  that is taken is never taken over: an account `olga@example.org` of the wall's own stays
  hers, and the provider's Olga becomes `olga@example.org-1a2b3c`.
- The role is read from the groups at every sign-in, and the activity log says when it
  changed. **A sign-in by the provider lasts 8 hours at the most**, however much it is used (or
  12 hours without use, or until qKVM restarts); then the button signs in again, without a
  question where the person's own sign-in at the provider still holds, and with the role their
  groups give them then. So somebody taken out of a group at the provider loses that role within
  8 hours; *Sign them out*, under *Identity provider*, ends at once every sign-in the provider
  made but that of the admin who presses it, live views included. Suspending the account here keeps that person out, whatever the
  provider says.
- A change here of anything that decides who gets what (the groups and their roles, who else may
  sign in, the email domain, the groups claim, the scopes, the client ID, the issuer, switching
  it off) signs out everybody the provider signed in, at once, live views included: they sign
  in again with the role the new settings give them. (Not the name on the button.)
- Such an account never has a password here, and the recovery key does not give it one. Its role
  is its groups'; which machines it may see is set here (*Edit*), and stays set.
- The provider does its own second step: qKVM's (*Two-factor sign-in*) is not asked of it.
- A sign-in by the provider does not outlast a restart: the button signs in again.
- Started with `--locked-start`, the client secret is locked with the saved passwords: after a
  restart the button works once somebody has signed in with a password.
- In an export the settings go with the part *Identity provider*, the client secret only in an
  encrypted file, and not the redirect URI, which is the address of the wall the file came from.
  Taken in, they come in switched off: an admin switches them on in the box, where the provider
  is asked first.

What is checked, for whoever reviews it: the authorization code flow with PKCE (S256) and
nothing else; a `state` and a `nonce` of each sign-in's own, kept ten minutes and taken once,
from the browser that began it (by a cookie of its own, `SameSite=Lax`, which a browser sends on
the way back from another site; over HTTPS a `__Host-` cookie, which no page on a name beside the
wall's can set); the code exchanged by the wall itself with the client secret;
the ID token's signature against the provider's published keys, RS256 or ES256 only (never
`none`, never HS256, never a key the token carries); a key it names and the set does not have
refused, the set fetched again for that at most every five minutes, and kept an hour in all;
its `iss`, `aud`, `azp`, `exp`, `iat`, `nbf` (with two minutes of leeway) and `nonce`; and
`iss` on the way back where the provider says it sends it (RFC 9207). Every sign-in, every
refusal with its reason, a role changed by groups and every change of the settings are in the
activity log, never a token, a code or the secret.

Entra ID, for somebody in more groups than fit in a token, sends none and says where to fetch
them: qKVM says so in the activity log, and refuses the sign-in. Have Entra send only the groups
given to the application, as below.

**Microsoft Entra ID.** Entra admin center, *App registrations > New registration*; redirect URI
of the platform *Web*: the one qKVM shows. *Certificates & secrets > New client secret*: its
*Value* is the client secret. The client ID is the *Application (client) ID*, and the issuer
`https://login.microsoftonline.com/<Directory (tenant) ID>/v2.0`. *Token configuration > Add
groups claim*: security groups, as *Groups assigned to the application*; then under
*Enterprise applications*, the application's *Users and groups*, assign the groups. Entra sends
each group as its *Object ID*: map those. (Or app roles: define them under *App roles*, assign
them, and set the groups claim to `roles`.)

**Google Workspace.** Google Cloud console, *APIs & Services > Credentials > Create credentials
> OAuth client ID*, of the type *Web application*, with the redirect URI qKVM shows under
*Authorized redirect URIs*; on its consent screen, *Internal*. The issuer is
`https://accounts.google.com`. Google sends no groups: leave the groups claim empty, set *Who
else may sign in* to the role everybody gets, and the email domain to your Workspace's.

**Authentik.** *Applications > Providers > Create*, an *OAuth2/OpenID Provider*: client type
*Confidential*, the redirect URI qKVM shows (strict), and a signing key (a certificate, for
RS256). Then an application with that provider. The issuer is on the provider's page,
*OpenID Configuration Issuer*: `https://auth.example.org/application/o/<slug>/`, with the slash
at its end. Its `profile` scope sends `groups`, by their names.

**Keycloak.** *Clients > Create client*, OpenID Connect, *Client authentication* on, the
*Standard flow* only, and the redirect URI qKVM shows under *Valid redirect URIs*; the secret is
under *Credentials*. Under *Client scopes*, the client's own (dedicated) scope, *Add mapper > By
configuration > Group Membership*: token claim name `groups`, *Full group path* off (the groups
then read `wall-admins`, not `/wall-admins`), added to the ID token. The issuer is
`https://keycloak.example.org/realms/<realm>`.

The Desktop App signs in through the provider too, by way of your browser: see
[Sign the Desktop App in through your browser](#sign-the-desktop-app-in-through-your-browser).
SAML and SCIM are not offered.

### Sign the Desktop App in through your browser

From 0.5.0 on, the Desktop App can be signed in to a wall without a password typed into it: it
shows a short code and opens the wall's page in your browser. You sign in there as always, with
the identity provider or with a password and its second step, and type the code. The program is
signed in as you a few seconds later.

- **Type the code only for a program you see in front of you.** The page says when the program
  asked, from which address and which one your browser has, and as whom it would be signed in, and
  asks you to say that the program is yours. Did somebody send you a link or a code? Press *No,
  this was not me*: whoever sent it would be signed in as you. The two addresses alone do not tell:
  a program on the same computer can have another one, and behind one gateway, or a proxy that qKVM
  was not told of (`--trusted-proxy`), everybody has the same.
- **The page names the address the program is connected to.** It is the one the program itself
  shows beside the code. Where it is not the address of the page, the page asks you to say that you
  know it: one qKVM can have several addresses, and so can a machine that only passes for yours. The
  code depends on that address, so a machine in between that names another one than its own is
  met by a code that does not fit. Not held off by this, as with a password: a machine at the very
  address of your qKVM whose certificate you accepted.
- **The code is never in the link.** The page's box is always empty, and an address with a code in
  it is not taken.
- **A code works once, for five minutes.** Five wrong ones end the request, and each counts for the
  address it was typed at as a wrong password does. An account answers at most twenty requests
  in five minutes, yes and no together.
- **Your password again.** Where you typed it for this browser more than ten minutes ago, the page
  asks for it beside the code. A wrong one counts as any wrong password.
- **The sign-in is one of your account's,** with your role and your machines, and a sign-in of its
  own from then on: the program stays signed in when you sign out in the browser, or when the
  browser's sign-in ends for want of use. One of an identity provider's account ends eight hours after
  you signed in at the provider, and with all else that ends a provider's sign-in. One of an account
  with a password ends after twelve hours without use, and at the latest 30 days after you typed
  the password in the browser.
- **To end it sooner,** sign out in the program, or press *Sign out my other browsers* (*Settings >
  Security*) in any browser of yours. A new password ends it as well, and so do an admin's *Sign out
  everywhere* and a restart of qKVM.
- **Who cannot:** a wall screen, a script's token, and somebody signed in by a proxy in front of
  qKVM ([below](#signing-in-through-a-proxy-in-front-of-qkvm)), who is signed in only while the
  proxy says so. A wall that was restarted locked (`--locked-start`) signs no program in this way
  until somebody has signed in with a password.
- The [activity log](#activity-log) has the steps: asked for, let in or turned away, signed in.
  Requests that come in quick succession are counted in one entry.

### Signing in through a proxy in front of qKVM

The other way, for a proxy that signs people in itself: where people already sign in in one
place (Authelia, authentik, Keycloak with oauth2-proxy, a company's own gateway), qKVM can take
that place's word for who somebody is. It is the reverse proxy in front of qKVM that signs
people in, and tells qKVM in a header:

```
qkvm --trusted-proxy 172.18.0.5 --sso-header Remote-User
```

```
map $http_upgrade $connection_upgrade {             # the live view is a WebSocket: passed on as one
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    location / {
        auth_basic "qKVM";                          # or auth_request to your identity provider
        auth_basic_user_file /etc/nginx/users;
        proxy_pass http://qkvm:8787;
        proxy_http_version 1.1;                     # a WebSocket needs HTTP/1.1 and these two headers
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;                # on another port than 443: $http_host, which keeps the port
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Remote-User $remote_user;  # set by the proxy: whatever the visitor sent under that name is gone
    }
}
```

- Whoever the proxy names is signed in as **the qKVM account of that name**, with the role
  and the machines that account has. There has to be one: *Settings > Accounts > Add
  account*, with the name the proxy sends (`olga`, `olga@example.org`) and no password.
  Somebody the proxy knows and qKVM does not is told so, and sees nothing.
- **The header is believed of the proxy named with `--trusted-proxy`, and of nobody else:**
  not of the visitor, not of another machine on the network, not of a program on the same
  computer. And only where it arrives once: a proxy has to *set* it, as above, not add its
  line to one the visitor sent. Make sure nothing reaches qKVM's port except through the
  proxy (publish it to the proxy's network only, or use `--allow-from` with its address).
- **The second step is the identity provider's.** Somebody it signed in is not asked for
  qKVM's own code, whatever rule is set under Accounts; that rule is for those who sign in
  here with a password. An account without a password cannot be signed in to by typing
  anything, and a copy of the data folder holds nothing of it to guess at.
- Access is taken away in either place: at the identity provider, or here, by suspending or
  removing the account, which ends its session at once.
- **A live view holds only while the proxy keeps vouching.** The page asks qKVM through the
  proxy every few seconds while it is shown; a live view of somebody the proxy has not named
  on a request for ten minutes (signed out there, or the page hidden that long) ends, and is
  opened again with a click. No live view keeps a sign-in alive by itself, password or proxy:
  only the person's own requests do.
- It cannot be had with `--locked-start`: whoever signs in elsewhere brings no password
  here, and without a key of its own qKVM could not open the saved device passwords (see
  [Keeping it running](#keeping-it-running)).
- Accounts with a password still sign in with it, which is the way in when the identity
  provider is down. Keep at least the first admin that way.

## Alerts

*Settings > Alerts* makes qKVM watch the machines and tell you when one goes offline, loses
its picture, has its login rejected or its certificate changed, reports a critical fault (a
server), and when that is over. A change counts once it has lasted about half a minute, so
one hiccup stays quiet.

- **Where they go:** to the destinations you add (*Add destination*, at the top right), as
  many as you like (fifty at the most), each of these kinds:
  - **Email (SMTP):** your own mail server, or Gmail. Always encrypted: STARTTLS on port 587
    or TLS on 465 (no other port), with the server's certificate checked; a server that does
    not offer STARTTLS on 587 is sent nothing. For Gmail: `smtp.gmail.com`, 587, your address
    as the user name, and an *app password* (Google Account, Security, App passwords), never
    the password of the account. Up to ten addresses to send to. The password is kept as it
    is typed, blanks at its ends too. One of fewer than four characters (those blanks not
    counted) is refused, typed or saved: what the server says back is shown with the password
    taken out, and one that short could not be told apart from the server's own words.
    For a mailbox of Microsoft 365 take *Email (Microsoft 365)*: Microsoft is ending password
    sign-in for SMTP ([Mail through Microsoft 365](#mail-through-microsoft-365)).
  - **Email (Resend):** mail through Resend, by its API key; the sender is of a domain you
    verified there.
  - **Email (Microsoft 365):** mail from one mailbox of your tenant, by an application of
    your own that may send as that mailbox and do nothing else. An administrator sets it up
    once ([below](#mail-through-microsoft-365)).
  - **Slack:** an incoming webhook, or a service that takes Slack's messages.
  - **Microsoft Teams:** a Workflows webhook (in Teams, *Workflows*, "Post to a channel when
    a webhook request is received"), sent an Adaptive Card with a button to the wall. The
    Office 365 connectors (addresses on `outlook.office.com` and `webhook.office.com`) were
    retired by Microsoft, take nothing any more, and are refused with a sentence saying so.
  - **Google Chat:** a webhook of a space (in Google Chat in a browser: the arrow beside the
    space's name, *Apps & integrations*, *Add webhooks*, then *Copy link*). Google offers them
    to Google Workspace accounts of a business, not to personal ones. It may mention nobody.
  - **Telegram:** a bot (from BotFather) and the chat it writes to: its number (`-100...` for
    a group or a channel) or a channel's `@name`.
  - **Discord:** a webhook (Server Settings, Integrations, Webhooks). It may mention nobody.
  - **Matrix:** a room of a homeserver, public or your own, by the homeserver's address, an
    access token and the room's internal ID (it starts with `!`; in Element: the room's settings,
    *Advanced*), not its `#name`. Best is an account made for this alone, which has joined the
    room: whoever holds an access token is that account. It is sent as a plain message, **not
    end-to-end encrypted**, in an encrypted room too: use a room without encryption. It
    mentions nobody.
  - **PagerDuty:** an integration of the Events API v2, by its routing key, in the US or the
    EU region. A problem opens an incident and "back to normal" resolves it: one incident per
    machine and kind of trouble (down, login, a problem, the screen), so a machine that goes
    offline and then answers without a picture stays one incident.
  - **Pushover:** the API token of an application you make at Pushover, and the key it goes to:
    your user key, or the key of a group made there for several people. Trouble of severity
    error or critical is sent at high priority, which sounds within a person's own quiet hours
    at Pushover too; the rest at normal priority. Never as an emergency, which repeats until
    somebody confirms it. Pushover takes 1,024 characters in a message: of many machines at once
    it names as many as go in, and counts the rest
    ([How they are delivered](#how-they-are-delivered)).
  - **ntfy:** a topic on ntfy.sh or on a server of your own, with an access token where it
    asks for one. A tap on the notification opens the wall at the tile.
  - **Gotify:** a server of your own, by its address and the token of an application you make
    there (*Apps*; the token of a client does not send). A tap on the notification opens the
    wall at the tile.
  - **Webhook (JSON):** anything that takes a JSON POST, signed (below).
- Every address, key, token and password of a destination is stored encrypted with the
  saved passwords, and never shown again: the list shows where it goes by its host only. A
  password, token or key goes only where it was saved for: where a destination is to be
  reached elsewhere (another host or port in its address, another mail server or port,
  PagerDuty's other region, another cloud, tenant or application of Microsoft 365), it is
  typed again, and the box asks for it.
- **Edited to send elsewhere, a destination starts with nothing known:** another address (a
  webhook's, a chat's or ntfy's, its path and topic included), another Telegram chat, another
  Matrix room or homeserver, another Pushover user or group key, another Gotify server or
  application token (the token is what names the application), another
  PagerDuty routing key or region, other recipients of a mail, or another mail server
  (for Microsoft 365, another cloud, tenant or application). What
  the receiver before was told is not carried over: the new one is told no "back to normal",
  no reminder and no "Backups are made again" of a trouble it never heard, and what waited for
  the destination is dropped (its log says "Not sent"). A trouble still open at the receiver
  before (a PagerDuty incident, a message in a channel) is closed there by hand, and a machine
  already in trouble is told to the new receiver at its next trouble. Its name, the events it is
  told, the machines it hears of, its quiet hours, its login, token or signing secret keep what it knows.
- **Each destination is told what it asked for.** *Tell it* ticks the events; *From* sets
  how serious one has to be (below); *KVMs* is all machines (new ones too), or chosen
  machines and groups, as an account is limited to some (a group's machines whichever are in
  it on the day). The kinds under *Tell me when* are the wall's: what is not ticked there is
  told to no destination and no browser.
- **Send test** on each tries it at once and says what its service answered, in its own
  words: a mail server's `535 5.7.8 Username and Password not accepted`, Slack's
  `invalid_token`, Telegram's `chat not found`, with every secret of the destination taken
  out. A machine's secret (a token, a key, a signing secret, and of an address its path, its
  query, and the name and password in it), whatever its letters, goes whole and in part.
  Whole in any case and spelling: its other signs changed or left out, and read through JSON's
  escapes, an address's percent escapes and HTML's character references (`&amp;`, `&#38;`); a
  percent escape is read as one byte, so a letter of two bytes written that way (`%C3%A4`) is
  not read as that letter. In part wherever six of its signs stand together as the text has
  them (not read through escapes), in any case, also within a word of the service's (an ntfy
  topic `office-alerts` takes `alerts` with it). What stands between an address's slashes in
  small letters alone is taken for a word of the address, such as `services` or `manual`,
  which qKVM cannot tell from the service's own words: it goes only where it stands as a word
  of its own, and so does a topic or an id written that way. A mail login's password is a
  person's: it goes whole only, in any case and spelling as above, composed or not, with the
  blanks at its ends or without them, and only where it stands whole, so that the server's own
  words stay. One of fewer than six letters and digits goes so only where it has two runs of
  them or more (`x9!Q#z`) and the text shows them in as many; with one run (`Mail!`), only as
  it is spelt, in any case. Its host is shown as it
  is (the list shows it too): a receiver that carries its token in its host name has it shown
  there. **Log** shows the last fifty deliveries since qKVM started: when, what, and how each
  went, after how many attempts.
- Every change is also written to the activity log, with or without a destination.
- **An alert says where to look.** *Link in alerts* is the address of the wall as you reach
  it; an alert then carries a link that opens the wall at the tile it is about. Leave it
  empty for alerts without one.
- **One machine can be left out:** *Settings > KVMs > Edit > Send alerts about this one*. For
  a test bench that is switched on and off all day, or a machine that sleeps.
- **A machine's screen can be watched** (below): *Settings > KVMs > Edit*, *No signal for* and
  *Screen unchanged for*, in minutes.
- **On a phone:** *Settings > Alerts > This browser* has them told to the browser it is pressed
  in, by Web Push ([below](#on-a-phone)): for any account, of the machines it may see.
- **Pause for maintenance:** *Pause alerts*, for an hour or for four, sends nothing new while
  machines are worked on, restarts included; the daily seal of the activity log is no alert of
  a machine and goes within a pause too ([Activity log](#activity-log)). When the pause is
  over, what is not as it was before it is told then, so nothing that went wrong meanwhile
  stays unseen; what went wrong and was put right within the pause is not mentioned. The
  changes are in the activity log all the same. An alert already on its way when the pause
  begins is sent as it would have been ([How they are delivered](#how-they-are-delivered)).
- **Quiet hours** of a destination recur, every day or on the days ticked, by this wall's
  clock (a container's is often UTC: set `TZ`). A window past midnight belongs to the day it
  starts on. Nothing new is sent there meanwhile; when they end, what is not as it was when
  they began is told, as after a pause, and as a pause they stop nothing that was already on its
  way. (A restart within them forgets what they held. A screen watch that goes off within them
  is not told there, nor then its end; one told there before them that is over within them is
  told over when they end, and after a pause, where the screen is still back then.)
- **Reminders** (off by default): every 30 minutes up to once a day, a destination is told
  again of a machine that is still offline, without a picture or with a problem ("Still: ...",
  and for how long). Not while alerts are paused, nor within its quiet hours.
- While alerts are on, qKVM keeps watching after everyone has signed out, and after a restart
  (see below). What each machine was last seen as is written down, so a machine that does not
  come back when qKVM does (after a power cut, most of all) is told about: two minutes after
  the start, which is the time qKVM gives its own network to come up before it believes
  that anything is gone.
- A JetKVM that is not on screen is only checked for answering, because looking at its
  picture would take its one viewer slot.
- For a [server](#servers), "lost its picture" means it was switched off, and a critical
  fault reported by its controller is told as one. So it does for a KVM whose power board
  says the computer is off: the alert says it is off or asleep (its power light is out, which
  rules out a cable that came loose). Without a board, or with one that says the computer is on
  (its screen asleep), it says the picture is gone.
- **After a restart qKVM goes on alerting by itself**, as it goes on watching. Not where it
  is started with `--locked-start`: the destinations are saved encrypted, and so are the
  devices' passwords, and until somebody signs in qKVM can then neither look at a device nor
  tell anybody. `GET /healthz` says `"locked": true` for as long as that lasts (both under
  [Keeping it running](#keeping-it-running)).

### How serious each event is

| Event | Severity |
|---|---|
| Offline (the KVM or the server's controller stopped answering) | critical |
| Server critical fault (its controller says so) | critical |
| Certificate changed | error |
| Login rejected, or a two-factor code needed (see [A KVM that asks for a two-factor code](#a-kvm-that-asks-for-a-two-factor-code)) | error |
| Other problem (what the tile shows as a problem) | error |
| Backup failed (a backup of the wall was not made: see [Backups](#backups)) | error |
| Picture lost (no video signal; a server switched off) | warning |
| Screen unchanged (a watch, below) | warning |
| Back to normal | info |

*From* "Critical only" tells offline and faults; "Errors and worse" adds the certificate, the
login, other problems and a backup not made; "Warnings and worse" adds the picture and the screen. "Back to
normal" is told exactly where the trouble it ends was told (whatever came between), so an
incident opened is closed; it is written down, so after a restart too. PagerDuty
is sent the severity as it is; ntfy is sent high priority for trouble, default for what is
over; Pushover and Gotify are sent high priority (1, and 8) for error and critical, normal (0,
and 5) for the rest. A machine told as offline that answers again without a picture is not told "picture
lost" where it was told as offline (it had none to lose); a destination that was not told it
was offline (it does not hear offline) is told the picture is lost. Its "back to normal" comes
with the picture.

### How they are delivered

- Each destination is sent to by itself, in the order things happened: one that is slow or
  away holds up neither the watching nor another destination.
- **Many changes at once are one message.** A switch that dies takes its machines with it in
  the same look: an email, a chat, Pushover, ntfy or Gotify is sent one message listing them:
  thirty by name at the most, then a count of the rest ("and 12 more"). Fewer are named where
  the service takes no more in one message: Pushover 1,024 characters (thirty go in where
  their names are short, eighteen where they are 40 characters long), Discord 2,000, Telegram
  4,096, Google Chat and ntfy 4,096 bytes; Matrix and Gotify are sent 4,000 characters at the
  most. No name is cut in the middle, and the count says how many are left out. What qKVM says
  of itself stands first in such a message and is never counted instead: the daily seal of the
  activity log, the end of a client secret, a backup that failed. A long text of one machine is
  cut there and ends in "...". So such a
  destination waits one look (about fifteen seconds) before the first message of a run, for
  the machines a look behind the others, and is left alone for one look more after a message
  of several. Between two messages to one destination there is a second at the least (Discord
  and Microsoft 365 two, Telegram three), within what each service allows. The JSON webhook
  and PagerDuty are sent each change by itself: a program, or an incident per machine.
- **Tried again** after 5, 30 and 120 seconds where the service was busy (429, and then after
  its own `Retry-After`, ten minutes at the most), broken (5xx) or did not answer in time;
  never where it said no (any other 4xx: a wrong token is not sent again and again; Pushover's
  429 as well, which says that the application's messages of the month are used up). Matrix,
  Pushover and Gotify say in their answer that they took the alert: a yes without that (from a
  sign-in page in front of the server, say) is no delivery, is said to be none, and is tried
  again. A message to Matrix tried again after an answer that got lost is in the room once: the
  server knows it by its number. Pushover is sent two alerts at once at the most, as it asks: a
  third destination there waits for its turn. A mail
  server's yes to the end of the message is the delivery: the line lost after it is no
  failure, and the mail is not sent again. One that takes the mail for some of its addresses
  and refuses the others is not tried again either (the others have it): the delivery log
  says it was not delivered, and which addresses were refused, in the server's words, and
  the destination counts as failing (below). A hundred alerts wait for one destination at the
  most; the oldest give way. A machine's
  trouble that was not delivered counts as told there all the same, so that its end goes there
  too: one given up on after all its tries, one refused at its one try, one that gave way when
  a hundred waited (no try at all), and one whose destination could not be sent to (the saved
  passwords locked, its settings that do not open).
- **Switched off, what waits is dropped.** Before each try, and once more right before it goes
  (after its turn and its name's lookup), what waits for a destination is held to its switches:
  the destination on, and alerts on (the daily seal of the activity log: the destination on),
  and neither switched off at any moment since it was handed over, even where it is on again
  by its next try; once a message of it went, the rest of it goes (PagerDuty is sent a change
  between two kinds of trouble as two events). Switched off, it is dropped: not sent, then or later. Its line in
  the delivery log says "Not sent" and why (`withheld`), and the destination is not counted as
  failing. A machine's trouble dropped so, a screen watch's too, is as if it never went there:
  that destination is not reminded of it, nor told that the machine is back to normal (an end
  or a reminder of it that waits behind it is dropped too), and the machine's next trouble is
  told there as any other. So it stays over a restart, but for the end of a screen watch that
  went off before it ([Watching a screen](#watching-a-screen)). That backups are made again is
  the one thing owed after it: where a failure was told, until it is delivered there (over a
  restart too), and told once alerts are on again; a destination switched off is owed nothing.
- **A pause or quiet hours stop new alerts only.** They are judged when an alert is routed. An
  alert already handed to a destination when they begin (waiting to be tried again, or being
  gathered with others for one message) is delivered as it would have been, or given up on as
  any other. Its tries stay bounded: four at the most, after 5, 30 and 120 seconds, each given
  fifteen seconds where the service does not answer (each of PagerDuty's two events of one
  change as much), so the last ends some three and a half minutes after its own first began
  (some four and a half for PagerDuty's two); a wait is longer only where the service itself
  asked to be left alone, ten minutes at the most each time. Alerts that wait for one
  destination go in turn (the JSON webhook and PagerDuty are sent one alert at a time), so
  while its service is away each one's first try comes after the tries of those before it.
  What changes while they are on is held and told when they end, as above. A test (*Test*)
  goes whatever the switches say.
- **Across a restart** (a known limit): an alert still waiting to be tried again when qKVM
  stops is not sent after it starts, though the wall counts it as told there, so a machine still
  down then is not told again. The one exception is that backups are made again, which stays
  owed until it is delivered.
- **A destination that fails** is written to the activity log when it begins to fail, with
  its service's words, and once more when it is delivered to again: not a line for every
  alert. The list shows its last error until then.

### What leaves the wall, and what never does

- An alert carries the machine's name, what happened and when, the machine's address (as
  the tile shows it), the text the tile shows for a problem, and the link. **Never** a
  password, a token, a picture, or anything of the wall but the link you gave. *Minimal
  content* on a destination leaves out the address and the text: the machine's name, what
  happened and the link.
- The words are fixed, with fixed places for the name, the event and the link: there are no
  templates, and nothing a name or a device sends can run. A machine named `<!channel>` does
  not call a Slack channel together, `<users/all>` calls nobody in Google Chat, Discord and Matrix
  are told to mention nobody, and a name with a line
  break in it cannot add a header to a mail.
- **Where qKVM may send.** Before every send the name is looked up, and every address it
  leads to is checked; the connection then goes to the address that was checked, with the
  name where the service looks for it (and its certificate checked for that name). No
  redirect is followed, no proxy is used, and no more of an answer is read than says how it
  went. Never sent to, whatever is ticked: the wall itself (the port qKVM listens on, at any
  of its addresses and on this computer's loopback), link-local addresses (169.254.0.0/16,
  where clouds keep their metadata service, and fe80::/10), the metadata services that sit in
  private ranges (`fd00:ec2::254`, `100.100.100.200`), the unspecified address, multicast and
  ranges kept for other uses; nor any of those written inside an IPv6 address (IPv4-mapped,
  NAT64, 6to4); nor an IPv6 address that names an interface of this computer (a zone, `%1` or
  `%25eth0` after it), which is refused where it is typed as well. The computer's own
  addresses are judged as `127.0.0.1` is, whatever the wall listens on: on Linux each interface's (its first IPv4 address, and every IPv6 one), on
  Windows every address the computer's name leads to, and everywhere the addresses of its
  routes out. Not known as its own: a second IPv4 address on a Linux interface, the interfaces
  of a Mac beyond those, and the host's addresses seen from a container. This computer
  (`127.0.0.1`, `localhost`, `::1`) and your own network's addresses (10.x, 172.16 to 31.x,
  192.168.x, fc00::/7, and 100.64.0.0/10, where Tailscale's are) only where the destination's
  *May be a private address* is ticked, which is off for a new one. The same holds for a mail
  server. *Email (Microsoft 365)* has no such tick: where a name of Microsoft's leads to such an
  address, nothing is sent there, and the delivery log says so. So a self-hosted ntfy, Gotify
  or Matrix homeserver on the network, over a tailnet, or on the same computer as qKVM (at
  another port than qKVM's) needs that tick.
- A webhook's JSON, as 0.3.2 sent it, with three fields more:
  `{"app": "QKVM", "event": "offline", "device": "Build server", "address": "192.168.1.20",
  "state": "offline", "previous": "online", "title": "...", "message": "...", "link": "...",
  "time": "2026-11-16T09:00:00Z", "id": "msg_...", "what": "offline", "severity": "critical"}`.
  `event` is `offline`, `no_signal`, `problem`, `unchanged`, `backup`, `recovered`, `log_seal`
  or `test`; `what` is the event as above (`offline`, `no_signal`, `unchanged`, `auth`,
  `certificate`, `fault`, `problem`, `backup`, `recovered`, `log_seal`, `test`). `log_seal` is
  the activity log's daily seal, where the destination asks for it.
- **The signature** (Standard Webhooks): each request has `webhook-id`, `webhook-timestamp`
  (Unix seconds) and `webhook-signature`: `v1,` and the base64 of HMAC-SHA256, keyed with the
  secret after `whsec_` (base64), over `webhook-id.webhook-timestamp.body`. The secret is
  shown once, when the webhook is added; *Make a new one*, under *Signing secret* in its
  *Edit* box, makes another, and the old one stops working. The libraries of standardwebhooks.com check it; a receiver should also
  refuse a timestamp more than five minutes off. *Send without a signature* is for a
  receiver that cannot check one.

### Mail through Microsoft 365

Microsoft is ending sign-in with a password for SMTP in Exchange Online. By its announcements of
[January](https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835)
and [December 2026](https://techcommunity.microsoft.com/blog/exchange/reminder-smtp-auth-basic-authentication-will-be-disabled-by-default-soon/4583078),
it is switched off by default for existing tenants in stages from the end of January 2027, and the
date it goes for good is to be named in the second half of 2027. A destination of the kind *Email (SMTP)* on
`smtp.office365.com` stops working once that reaches your tenant, unless an administrator has
its mailbox exempted at Microsoft, which lasts until March 31, 2027. *Email (Microsoft 365)*
takes its place: qKVM signs in as an application of your tenant and sends by Microsoft Graph,
over HTTPS.

The application gets one right, to send as one mailbox. It reads no mail, and it cannot send
as anybody else. Whoever sets it up needs the role Application Developer in Microsoft Entra (or
one that may do more), and Exchange Administrator for step 5.

1. **The mailbox.** Choose or make the one the alerts come from. A mail that cannot be
   delivered comes back to its inbox, so somebody should look there now and then.
2. **The application.** In the [Microsoft Entra admin center](https://entra.microsoft.com):
   *Entra ID*, *App registrations*, *New registration*, a name such as `qKVM alerts`, and
   *Single tenant only* under *Supported account types*. No redirect URI. Note the *Application
   (client) ID* and the *Directory (tenant) ID* of its *Overview*.
3. **No API permission.** Leave *API permissions* as it is, and add no `Mail.Send` there: that
   one is for every mailbox of the tenant, and it adds to the right of step 5 instead of being
   held back by it. (The `User.Read` a new application has counts only where a person signs in.)
4. **The client secret.** *Certificates & secrets*, *New client secret*. Microsoft allows 24
   months at the most and recommends less than 12. Copy its *Value* at once (it is shown
   this once, and it is not the *Secret ID*), and note the day under *Expires*.
5. **The right to send, for that mailbox alone.** In
   [Exchange Online PowerShell](https://learn.microsoft.com/en-us/powershell/exchange/connect-to-exchange-online-powershell),
   with the *Application ID* and the *Object ID* the application has under *Enterprise apps* in
   Microsoft Entra (the object ID under *App registrations* is another one):

   ```powershell
   Connect-ExchangeOnline
   New-ServicePrincipal -AppId <application ID> -ObjectId <object ID> -DisplayName "qKVM alerts"
   New-ManagementScope -Name "qKVM alerts" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'alerts@example.com'"
   New-ManagementRoleAssignment -Name "qKVM alerts" -App <application ID> -Role "Application Mail.Send" -CustomResourceScope "qKVM alerts"
   ```

6. **Check the limit.** The first line should say `InScope` True for `Application Mail.Send`, the second
   False, with any other mailbox of yours:

   ```powershell
   Test-ServicePrincipalAuthorization -Identity <application ID> -Resource alerts@example.com
   Test-ServicePrincipalAuthorization -Identity <application ID> -Resource somebody.else@example.com
   ```

7. **In qKVM:** *Settings > Alerts > Add destination > Email (Microsoft 365)*: the tenant, the
   application's ID, the secret's value and the day it ends, the mailbox, and up to ten
   addresses to send to. Then *Send test*. A change in Exchange Online takes from 30 minutes to two
   hours to count, though the check of step 6 shows it at once: until then the test says
   that the application may not send from this mailbox.

**When the secret ends**, Microsoft takes no more mail from qKVM. So the day it ends is asked
for with it (Microsoft tells it to an application only with a right to read every application
of the tenant). 30, 14, 7, 3 and 1 days before, and on the day, qKVM sends a mail to the
addresses of this destination and writes a line in the activity log; from 30 days before, the
list under *Settings > Alerts* shows it too. The mail waits while alerts are off or paused, and
for the end of quiet hours. What was said is saved with the destination: where such a day passes
while qKVM or the destination is off, one mail and one line follow once it is on again, and a
restart says nothing twice. Where its addresses change within those 30 days, they are mailed
within a quarter of an hour. To renew it: make a new secret as in step 4, enter its value and
its day under *Edit*, send a test, and delete the old one in Microsoft Entra.

- The client secret is stored encrypted, as every secret of a destination, and goes only to
  Microsoft's sign-in, for the cloud, the tenant and the application it was saved for. The
  access token it brings lasts about an hour and is kept in memory only. It is forgotten when it
  ends, when qKVM locks the saved passwords, and when the destination is changed, switched off or
  removed.
- A mail has no copy under *Sent Items*, so that the mailbox does not fill up. `HTTP 202` in the
  delivery log means that Exchange Online took it, not yet that it arrived.
- Let the wall reach `login.microsoftonline.com` and `graph.microsoft.com` on 443. The
  national clouds have hosts of their own, chosen by *Microsoft's cloud*: GCC High
  (`login.microsoftonline.us`, `graph.microsoft.us`), DoD (`login.microsoftonline.us`,
  `dod-graph.microsoft.us`) and China, run by 21Vianet (`login.partner.microsoftonline.cn`,
  `microsoftgraph.chinacloudapi.cn`). GCC is on the worldwide ones.
- Why not SMTP with OAuth: it needs SMTP sign-in switched on for the mailbox, the security
  defaults of the tenant switched off, and full access to the mailbox by Microsoft's own steps.
  Microsoft describes the limit to one mailbox under
  [Role Based Access Control for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac).

### From 0.3.2

A wall of 0.3.2 had one address. It is its first destination after the update, of the kind
its *Service* said ("Work it out from the address" still does), with *May be a private
address* ticked, since every address could be one then: an address on `127.0.0.1` or
`localhost` (a relay or an ntfy on the same computer) keeps working. Two things are new for
it: link-local addresses and the wall itself (qKVM's own port) are refused, and a JSON webhook
carried over is sent unsigned until *Make a new one* in its *Edit* box makes it a secret.

**Alerts go through no proxy any more.** 0.3.2 posted them through the proxy the environment
named (`HTTPS_PROXY`, `HTTP_PROXY`); 0.4.0 connects to the address it has checked, directly, so
that a proxy cannot be made to carry an alert somewhere the rules above refuse. A wall that
reaches the internet only through a proxy stops alerting after the update (the activity log
and the list say why). Behind such a proxy, let the firewall pass the wall's connections to
the services it alerts (HTTPS on 443 to their hosts, the mail server on 587 or 465), or send
the alerts to a service on your own network (an ntfy, a Gotify or a mail relay of your own, with *May be
a private address* ticked), which passes them on.

Until the first destination is changed in 0.4.0, its address is also kept where 0.3.2 reads it:
a wall that goes back to 0.3.2 (an update that did not start, `qkvm --roll-back`) finds it there
and goes on alerting. `GET` and `PUT
/api/v1/alerts` and `POST /api/v1/alerts/test` keep their fields and their meaning: they
speak of the first destination (`webhook`, `format`, `forget_webhook`, `has_webhook`,
`last_sent`, `last_error`; `private` is new). The rest is under
`/api/v1/alerts/destinations` (see [The API](#the-api)).

### Watching a screen

A machine whose tile shows a screen has two watches on its *Edit*, each in minutes (empty is
off, a day the most). Each is told through the alerts, with the picture that set it off kept
on the wall, and again when it is over ("back to normal"), where it was told.

- **No signal for N minutes:** the KVM's own signal flag has said "no signal" for that long,
  as the alert round sees it (every fifteen seconds, settled over two looks). The computer
  sends no picture: it is off, asleep, its screen switched off, or its cable out. A machine
  with this watch has no "no video signal" alert at the half minute; it is told after its
  minutes, and "a picture again" only where that was told (and not dropped by a switch: see
  [How they are delivered](#how-they-are-delivered)). Where that was told is kept in memory:
  after a restart, the end of a watch that went off before it is told wherever "back to normal"
  is heard. A KVM that stops answering ends the run; what was told stands until a picture comes.
- **Screen unchanged for N minutes:** every picture the wall had of the machine in that time
  looked the same. These are the pictures the wall gets anyway, while the tile is on a screen
  somewhere (a wall screen, a browser): no session is opened for it and nothing is asked of
  the device, so with nobody looking nothing is compared and nothing is said. Each picture is
  shrunk to 64 by 36 squares, each the average brightness of its part of the screen, and
  counts as another where two squares differ by more than 10 of 255 from the first picture of
  the run: the noise of a capture and of JPEG does not count, a pointer that moves, a clock
  that ticks or a line of text does. Eleven minutes without a new picture, or the KVM's own
  "no signal" picture, starts the run again.
- **What they do not mean.** "Unchanged" is not "hung": a screen nobody uses looks the same
  too (a login screen, a console at its prompt), and a hung computer whose cursor blinks or
  whose clock ticks has a screen that changes. "No signal" is not "off": a screen that sleeps
  sends nothing either. Neither tells a crash screen from another, and no text is read.
- **What they cost:** nothing for a machine without them. With "unchanged", at most one
  picture every fifteen seconds is compared, where a new one came: decoded in the video worker
  (the process of its own, without the saved passwords, that every picture a device sends is
  decoded in; one while any machine has the watch) and shrunk in a thread, about 10 ms of one
  core for a tile's picture and 25 ms for one of 1920 by 1080. A PNG is not compared.
- **The picture kept** is the last one of each machine (the next alert's takes its place), in
  `alert-pictures` in the data folder, the owner's alone, for 30 days, and it goes with the
  machine when that leaves the wall. For "no signal" it is the last picture with a signal the
  wall had, and none where nobody looked at the machine. The alert's line in the activity log
  has *Picture*, for an admin (in *Settings > Activity*, and under *Done to it* beside the
  machine's history; for a program, `GET /api/v1/devices/{id}/alert-picture/{stamp}` in
  [The API](#the-api)). It is never sent with an alert.
- As every alert: nothing goes off while alerts are paused (what is so when the pause ends is
  told then; one already on its way when it begins is sent), nor for a machine whose alerts are
  off. A watch is told whatever kinds are
  ticked in *Settings > Alerts*, since it was asked for on the machine itself; its "back to
  normal" only where *It is over* is ticked; and each destination as it asked (*Screen
  unchanged*, *Picture lost*, *Back to normal*). A webhook's JSON has `event`
  `unchanged` for a screen that looked the same, `no_signal` for no signal and `recovered`
  for either being over. Which watches stand is written down (`screens.json`), so that the
  "back to normal" comes after a restart too. The minutes go into an export with the machine.

### On a phone

*Settings > Alerts > This browser* has the alerts told to the browser it is pressed in, by Web
Push: on a phone, a notification, and a tap on it opens the wall at the tile it is about. Any
account may do so for its own browsers, and is told about the machines it may see; the list
under it shows the account's browsers, and to an admin everybody's, each with when an alert
last reached it, or why not, and *Remove*. A browser told another account's alerts is turned on
for this one once that account or an admin has removed it (an admin may take it over).

- **What it needs.** The wall reached over HTTPS, with a certificate the phone trusts: a name
  of the wall's own with a certificate from a public authority, or from one the phone was given.
  The certificate qKVM makes itself, which a browser warns about, does not do. On an iPhone or
  iPad (iOS 16.4 or later) the wall has to be added to the Home Screen (*Share*, *Add to Home
  Screen*), opened from there, and turned on there. And alerts on (*Watch the KVMs and send
  alerts*): the browsers are told what the destinations are, with or without a destination.
- **Through whom.** A browser is reached through its maker's push service: Apple's for Safari,
  Google's for Chrome and most browsers on Android, Mozilla's for Firefox, Microsoft's for
  Edge. The wall posts each alert there, and the service carries it to the phone without being
  able to read it: it is encrypted for that browser alone (RFC 8291) and signed with the wall's
  own key (RFC 8292), which the wall makes the first time a browser is turned on and keeps
  sealed with the saved passwords. The service sees that an alert went to the browser, when,
  and how long it is (padded). As whose the alerts are, the wall gives `https://qkvm.com`,
  which names nothing of it: never its address.
- **What an alert carries:** the machine's name and what happened, as the webhook says it, and
  which tile it is about. Never a password, a token, a machine's address or a picture.
- **When.** As every alert: not for a machine whose alerts are off, of the kinds ticked; a pause
  stops new ones, and what is not as it was when it ends is told then. What waits for a browser
  (its push service away) is held to the switch before each try and right before it goes:
  alerts switched off, now or at any moment since it was put in, it is dropped; one already on
  its way when a pause begins is sent. A
  suspended account's browsers are told nothing; an account that is removed takes its browsers
  with it. A phone that is off gets, when it is on again, what came within a day.
- **A known limit:** the wall keeps no record of what each browser was told, as it does for a
  destination. Where alerts were switched off while a machine's trouble waited for a browser,
  so that the trouble was dropped, that browser may be told later that the machine is back to
  normal, without the trouble before it.
- **Sending** holds up neither the watching, nor a destination, nor another browser: each
  browser's alerts go in the order they happened, eight sends at a time from the whole wall,
  each given 15 seconds, tried again after 5, 30 and 120 seconds where its push service was
  away, and 20 waiting for one browser at the most (the oldest give way). A browser its push
  service says is no longer subscribed is taken off the list.
- **Where it may send:** only to the address the browser's push service gave it, which has to
  be https on port 443 to a name on the internet; and every address that name leads to has to
  be one of the internet's (not loopback, a private range, link-local, site-local, nor an IPv4
  address of those inside an IPv6 one, nor the local-use NAT64 prefix `64:ff9b:1::/48`), and the connection goes to the
  address that was looked at. A name
  that leads into the wall's own network is not sent to, and its browser says so.
- *Send a test* tries this browser (one test every five seconds for an account). A wall whose
  clock is far out is refused by the push services (its signature runs out by that clock).

## Export and import

*Settings > Export and import* writes the wall to a file, and takes a file in: to keep what
was set up, to fill a second qKVM without typing every device again, or to move to another
computer.

**Export** asks for your password again, and for what the file is to hold: the KVMs and
servers, the saved actions, the alert settings, the wall's settings.

- **With a passphrase** it is an encrypted file (`qkvm-<date>.qkvm`). It holds everything,
  the passwords of the devices, the texts of saved actions and every alert destination
  included, and opens with that passphrase only (scrypt and AES-256-GCM, as the saved
  passwords themselves are kept). The passphrase needs ten characters or more; keep it
  somewhere else than the file. Nothing of the wall can be read off the file without it,
  not a name and not an address either (its size says roughly how much is in it). The
  password of a tile of a kind this version does not know (from a later version's settings)
  is left out, and counted among those not in the file.
- **Without one** it is a plain file (`qkvm-<date>.json`): the same, with every password
  and the alert destinations left out, and the saved actions that type a text left out with
  their text. It can be read, compared and kept anywhere.

**Import** reads either kind and says what is in it before anything is taken: every device
with its address, how its certificate is checked where that is not the usual way, and where
its console link leads; every saved action with what it does, and for one that types a text,
the text (which the wall shows nowhere once it is saved). A file may come from somebody
else: read that list. Then it takes in what you tick.

- KVMs and servers are **added** where the wall has none at that address, and none that is
  the same device under another address (known by what it says it is, or by its
  certificate). The page asks "keep both?" about such a one; a file cannot be asked, so it is
  left out and said, unless the wall it comes from was told "keep both" for that very tile.
- A saved action is added where the wall has none of that name, whatever it does.
- Nothing that is on the wall is changed or removed by a file, and taking the same file in
  twice adds nothing twice.
- A device from an encrypted file works at once, with the password and the remembered
  certificate it came with. One from a plain file says "Login failed" on its tile, with
  *Update login* beside it, until its password is typed.
- The alert settings and the wall's settings, of which there is one set, are **replaced**,
  and only where you tick them. A file without alert destinations leaves those the wall
  has. The link an alert carries back to the wall, and a pause, are the wall's own and are
  in no file.
- No device is talked to while a file is read. What does not pass (an address that is none,
  a kind of device this version does not know) is left out, and said.

A file written by hand in the same form is taken in as well: a list of devices as
`{"format": "qkvm-export", "version": 1, "devices": [{"url": "https://192.168.1.20",
"kind": "kvmd", "username": "admin", "password": "..."}]}` fills a new wall in one go. A
plain file with passwords in it is whoever wrote it's own to look after; the page says so
when it reads one.

**Not in any such file:** accounts, tokens and display links, two-factor keys and the
recovery key. Each is locked to the key of the qKVM it was made on, and could be carried
over only by carrying that key. Nor the [history](#history) of what the wall saw: that is what
happened here, not a setting, and an import leaves the one that is here as it is. A KVM that asks for a two-factor code is
in the file as one that does, and needs a code where the file is taken in: qKVM's session on it is in no file.
A version before 0.6.0 that takes the file in sends the KVM its password alone, which it refuses: update that one first.
To keep a whole qKVM, accounts and all, use
[Backups](#backups), or keep a copy of its
data folder with qKVM stopped, plus a separately protected backup of its server storage key.
Keep a record that pairs those backups; an account password or recovery code cannot replace
that key. See [How it is protected](#how-it-is-protected).

An export is written to the activity log, with who made it and whether it was encrypted
(a wrong password at it as well), and every device a file adds is written there by name and
address, as one that is typed in is.
A token cannot ask for one, and neither can an account that only your identity provider
signs in: it has no password here to be asked for. Export as an admin that has one.

## Backups

*Settings > Backups* has the wall write an encrypted backup of itself to a folder every day:
everything it takes to bring the wall back on another computer, in one file that opens with
the backup key's recovery kit and with nothing else. An admin's to set up, as every setting is.

### What is in a backup

- The settings as the wall keeps them: the KVMs, servers, PCs and virtual machines with their
  passwords and remembered certificates; the saved actions; the accounts with their roles,
  the machines they may see, what their passwords open and their two-factor keys; the
  tokens and display links; the recovery key's record; the alert settings and destinations
  with their secrets; the identity provider as it is set up; the wall's own settings.
- The wall's data key, which every saved password in those settings is sealed with: the
  accounts' passwords open it, so a wall restored with another would lose them.
- The activity log, every file of it, with its key and the place its chain had come to. A
  backup begins with a seal of the log (why "backup"), and the restored log checks as the
  wall's did.
- The history, where *With the history* is ticked. It can be large, and a wall comes back
  without it.

Not in it: the backup key itself, this one or any other (a restored wall has none until its
admin makes one); the server storage key (a restore makes one of the new folder's own); the key
that opens the saved passwords at a start (`unlock.key`: the restored wall makes and fits its own
at the first sign-in); who is signed in; the wall's own HTTPS certificate (made anew, and
browsers ask once more); the program's log; the pictures kept for screen alerts.

A backup is not an export. An export ([Export and import](#export-and-import)) is a file for a
person to take devices and settings to another wall, sealed with a passphrase they choose,
read entry by entry on the way in, and never holding accounts. A backup is the wall itself,
made by the clock, and restored only into an empty data folder, as it was.

### Setting it up

1. **Make the key.** *Make the backup key* asks for your password, then shows the key's
   recovery kit, once (see below). Print it, or save it as a file, and keep it apart from
   the wall.
2. **Name the folder:** a whole path on the computer qKVM runs on (`/srv/qkvm-backups`,
   `D:\qkvm-backups`). It may be a mounted share or a folder another tool copies elsewhere;
   not the data folder, which it would go with. A folder that is not there is made, its owner's
   alone, but only inside a folder that is there: a share that is not mounted leaves its mount
   point empty, and backups made below it would be on the computer's own disk. FTP, Dropbox,
   Drive and S3 are not built in.
3. **Choose** the hour (3 at night by the wall's clock, unless you choose another), how many
   to keep (7), and whether the history goes in. Switch them on and save.

The first backup is made the next time the hour comes; *Back up now* makes one at once. One
missed while qKVM was not running is made soon after it starts. On the night the clock is set
back, the hour shown twice runs at its first; on the night it is set on, an hour it skips runs
at the first minute after it. Times saved while the computer's clock was a day or more ahead
(set right since) would have held the next backup back until they came round: they are set to
now at the clock's next look, and the activity log says so. While backups are on, qKVM
keeps the saved passwords open after the last sign-out, as it does while alerts are on: a
backup at night seals with the backup key, which the vault keeps. Started with
`--locked-start`, nothing is made until somebody signs in, and every run says why it made none.

Each backup is one file, `qkvm-backup-<key id>-<date>-<time>.qkvmbackup` (the key it opens with,
by the id its kit names, and the time in UTC), the wall's account's alone. It is written under
a name of its own and takes that name only once it is whole, on the disk, and has been read
back with the key. Only then do the oldest of this key's backups beyond those to keep go: those
older than the new one, never the new one, and never one whose name is later than it (made
while the clock was ahead: it stays until that time has come). A file counts as one of them
by what is in it, not by its name: it opens with the key and was made at the time its name
says. Any other of such a name is neither counted nor removed. `qkvm.log` says how many are
damaged or no backups at all, and names the newest of them: these you may delete. It says too
how many it left alone and cannot tell: a run looks into the newest 2000, and a file may be a
later version's, or a good backup that somebody gave another name. A run cut off leaves no
backup behind, and the next run takes away what it left (a `.partial` file of this key's).
Backups of another key are never touched: another wall's in the same folder, or this wall's
from before its key was made new. Settings says how many there are; delete them yourself when
they are no longer wanted. Nothing else in the folder is touched either. *Verify the latest*
reads this key's newest backup whole with the key, restores nothing, and says what it holds:
machines, accounts, saved secrets and whether each opens, the activity log, the history. After the folder is changed, the latest is the new
folder's, and there is none until a backup is made there; the last run says where the backup
it made is.

**A folder that never answers** (a share whose server is gone, mounted so that it waits for
it for good) holds a run without end. After an hour the run is said to have failed, and alerted,
once, also where qKVM opened its listeners anew meanwhile (a changed address, HTTPS switched on);
its thread, which nothing can stop, goes on waiting for that folder. Settings says what waits
and since when, and once a day at the hour an alert says so again. No other backup is begun into
that folder meanwhile, by any name for it that this computer gives it: a junction or a link to it,
a short name, another spelling, and on Windows a mapped drive and the share's `\\server\share` name.
On a share whose server gives no file numbers, no backup is begun into any folder of its volume:
every share that reports the same volume number is held, of any server and by any name. Where
that number is 0 (some servers say 0 for every share of theirs) the share is told apart by its
root as well (on Windows its `\\server\share`, also behind a mapped drive; on Linux the source of
its mount, as `//server/share` or `server:/export`), so a share of another server is another;
where the root cannot be had, every share numbered 0 is held. Such a share numbered 0 and reached
by another name of its server (its address, say) is not known as the same. On Linux a second
mount of the same share usually has a device number of its own, and is not known as the same
folder either (a bind mount of it is). A backup begun beside the one that waits, in a folder not
known as the same, still leaves that one's file in the making alone: each run's is its own. Move
the backups to another folder and they are made there. A
restart of qKVM frees what waits; a run that ends by itself once its folder answers is said in
the activity log, and its backup is kept.

**A run that fails** is a line in the activity log, the last run in Settings says why, and
every alert destination that asks for *Backup failed* (severity error, ticked for a new
destination) is told; none while alerts are off. A run that fails within a pause, or within a
destination's quiet hours, is held as a machine's change is: told when they end where backups
still fail, and not at all where a backup was made meanwhile (a restart within them forgets
it; the next run that fails is told). The next backup that is made is told as back to normal
where the failure was told (when a pause or quiet hours end, where it is made within them), a
restart of qKVM between (who was told is kept with the settings). Every run, made or
not, is in the activity log with the folder it was made for, and so
are a key made, the settings changed and each Verify. A run that ends after its folder or
the key was changed (it was under way then) is said there as that folder's, and leaves the
last run, the latest backup and the next run in Settings as they were, and alerts nobody:
they are of the backups as they are set up now.

### The recovery kit

The backup key is 32 random bytes of the wall's own, apart from every other key it has. The
wall keeps it sealed in its vault, so that a backup at night needs nobody, and shows it once,
when it is made, as its recovery kit: the key in fourteen groups of four letters and digits,
what it opens, and how to restore. No page, answer, log or export ever holds it again. The kit
is all it takes to restore a backup on a new computer, and it opens every backup made with
that key: whoever has a backup and its kit has every device password in it. A backup also
carries the key the wall seals its own secrets with (accounts' passwords and second steps work
only with it), so a backup and its kit together open the wall's settings file too: the kit is
as strong as the wall's own key, and is kept as carefully. Keep it as a password is kept,
printed and put away or in a password manager, and not on the computer qKVM runs on or in the
folder of the backups.

*Make a new key* (it asks for your password) shows a new kit, once. Backups made from then on
open with the new kit, and those made before with the kit before: keep that one for as long as
you keep them. A backup being made at that moment takes its key with the settings it holds,
at one moment: what it holds of the wall from after the new key opens with the new kit only.
No backup holds a backup key, its own or another, so a kit opens the backups made with it and
nothing in them leads to a later key. The backups made before are no longer pruned (they are
another key's now): delete them yourself when they are no longer wanted. A new key changes
nothing in an older backup. Where an older kit may have been seen, delete the backups made
with it, and change the passwords of the devices.

A kit that is lost cannot be shown again: make a new key, and the backups made from then on
open with the new kit. The backups made before it open with nothing.

### Restoring

On the new computer, with qKVM installed and not running:

1. Copy the backup file there, and save the kit as a text file (or have the key at hand to
   type).
2. Run, with a data folder that is new or empty:

   ```
   python -m qkvm --restore qkvm-backup-43d96c035ccc455a-20261117-030000.qkvmbackup --backup-key kit.txt --data-dir /var/lib/qkvm
   ```

   Without `--backup-key` it asks for the key, where it runs in a terminal. The key itself is
   never given on the command line, where other users of the computer could see it.
3. It refuses a data folder with anything in it, a backup made with another key (it names the
   key the backup needs), one made by a later version of qKVM, and one in which anything was
   changed, cut off or added: it reads the whole file and takes back whatever it wrote before
   it found that. Then the wall is in the folder, its settings sealed with a server storage
   key of the new folder's own (beside it as `<data folder>.keys/vault.key`, or where
   `--vault-key-file` says: keep a separate private backup of it, as
   [How it is protected](#how-it-is-protected) says). A restore that fails leaves the storage
   key where it is, whoever made it (another restore may have been given that file meanwhile),
   and the next restore into the folder uses it; a key is written whole before it is put in its
   place, so a restore stopped as it makes one leaves none or a whole one. On Linux and macOS the
   key's folder must be on a volume that takes hard links and keeps the key private to the
   server's account (not FAT or exFAT): elsewhere no key is made and the restore is refused, and
   `--vault-key-file` chooses another place; an empty `.qkvm-key.lock` stays there beside a key
   once one was made. On every system no key may be named so, nor `.qkvm-key-` and 16 hex digits
   and `.part`, the file a key is written into first. On Windows a `.qkvm-key.lock` carried there
   from Linux or macOS, or left by a power cut, keeps a first key from being made: remove it by
   hand while no qKVM is making a key there. A line in the activity
   log says it was restored, from which file, and the log is checked as `python -m qkvm.checklog --data-dir`
   checks it. While it runs, the folder is held for it (`qkvm.restoring` in it): a second
   restore into the same folder is refused until it ends, and takes nothing away. A restore
   that was stopped before it finished (the computer went down, it was killed) leaves that
   file, with what it had written: run the same command again, and it takes away what the
   stopped one wrote, and nothing else, and begins again. It writes the settings (`qkvm.json`)
   last, after its line in the activity log: a folder with them in it is a wall, which the same
   command refuses, and its line is there. Until then qKVM does not start on the folder: it says
   to run the same command again. Beside anything else in the folder it is refused as ever, and the
   folder is left as it is.
4. Start qKVM with that data folder and sign in as before. Until somebody signs in, the
   restored wall watches nothing and sends no alert (the key that opened its saved passwords
   at a start was the old computer's); from the first sign-in on, it carries on by itself as
   before, or as `--unlock-file` or `--locked-start` say.
5. Make a new backup key in *Settings > Backups* (the restored wall has none, since a backup
   holds no backup key) and keep its kit, then switch backups on again once this is the only
   wall writing to their folder. A restore leaves them off, so that two walls never both
   write, and prune, one folder. The kit you used opens only the backups made with it.

Everything else comes back as it was: every account with its role, its machines, its password
and its second step; the identity provider as it was set up, switched on or not; the tokens,
the destinations, the recovery key. A restore makes nothing more than it was.

### What a backup does not protect against

- **A lost kit.** Nobody can open the backups made with it, qKVM included.
- **Somebody with a backup and its kit.** They have every device password in it, and every
  account as it was.
- **One disk for both.** A folder on the disk the wall is on goes with it: keep the backups on
  another disk, a share, or a folder copied elsewhere.
- **What happened since.** A backup a day can be up to a day old.
- **Others who may change the folder.** They can neither read a backup nor change one
  unnoticed, but they can delete them. Keep the folder writable by qKVM's account alone (on a
  share, by the share's own rights).
- **What the machines hold.** The settings of the KVMs and controllers themselves, their
  firmware and the computers behind them are not in a backup.

### How a backup is sealed

Each file has a key of its own, derived from the backup key and random bytes in its head
(HKDF-SHA256); its content is compressed and sealed with AES-256-GCM in pieces of a mebibyte,
each bound to the head and to its place, so that a file cut short, added to or changed anywhere
is refused as a whole. The head says in clear that it is a backup of qKVM's, which version of
the format and of the program made it, when, and which key opens it, by a mark of the key that
gives nothing of it away; nothing of the wall can be read off a backup but its size.

## Scripts and wall screens

*Settings > Tokens* makes two things that use qKVM without a person signing in. Both are
shown once, qKVM keeps only what it needs to know them again, and an admin can take either
back at any moment. Neither can change settings, accounts, devices or other tokens: that
takes a person.

**A link for a wall screen.** Open it once in the browser of that screen. The browser keeps
it (until the link runs out or is taken back), shows the wall as a display, and when qKVM has been restarted it comes back in by
itself: nobody has to stand at the screen with a keyboard after a power cut. It can look at
the machines it was made for, and no more than look. (The pictures are back by themselves
as well: qKVM carries on after a restart, see [Keeping it running](#keeping-it-running).
Only where it was started with `--locked-start` are they back once somebody has signed in
anywhere.)

**A token for a script** has a role (viewer: look; operator: look, and act on machines),
the machines it is for, and a date it works until. The script sends it with every request:

```
curl -H "Authorization: Bearer qkvm_..." https://qkvm.example:8787/api/v1/status
```

What a script may ask for, and what each request answers, is in [The API](#the-api): a
token with the role viewer may look (`GET /api/v1/wall`, `/status`, a picture), one with
the role operator may also act (`GET /api/v1/actions`, `POST /api/v1/devices/{id}/actions`).

- Every answer is JSON. A refusal is `{"code": "...", "message": "..."}` with a status that
  fits: 401 without a valid token, 403 for what its role does not allow, 404 for a machine
  it is not for, 409 `busy` while something else is being done to that machine, 502 when
  the device refused or did not answer.
- After a restart qKVM carries on by itself, and a token works as before. Where it was
  started with `--locked-start`, a token is answered `503 locked` until somebody has signed
  in, because qKVM cannot reach its devices before that: that is not the way to start it
  where scripts run unattended. (The same answer comes for as long as the key it carries on
  with cannot be read, or does not fit yet: `GET /healthz` says `"locked": true` then.)
- A token cannot ask for a way into a server's console, cannot type a saved text (it could
  read it back off the screen), and has nothing to sign out of.
- What a token did is in the activity log under its name.

## The API

Everything the page does, it does through this interface, and so can any other program:
a script, a monitoring system, a program of its own that shows a wall (the Desktop App is
one). The paths are under `/api/v1/`, and the `v1` is the version of the interface. This
chapter is what a wall promises such a program. A wall and the programs that talk to it are
upgraded at different times, so the promise is kept from one version of qKVM to the next;
[Clients and versions](#clients-and-versions) says how a program keeps its side.

### The promise

- **What is promised** is what this chapter lists: the requests in the table below, who may
  ask each, what it takes, what it answers and with what kind of value in each field, and the
  codes it refuses with; the records a machine, how a machine is and an account are described
  as; the errors. The other requests under `/api/v1/` are the page's own and change with it
  (they are named at the end): a program written against them is written against one version
  of qKVM.
- **Within `v1`, requests, fields, states, codes and words are added; none is taken away or
  given another meaning.** A request keeps its method, its path and the role it takes; a
  field keeps its name and its kind (a text stays a text, and one that may be null is said to
  be so where it is described). A change that would break a program written against `v1`
  gets a path of its own (`/api/v2/`) beside this one.
- **A program leaves out what it does not know.** A field, a state, a code or a word of `can`
  it has not met is one that was added since: an answer with more in it than the program
  expected is not wrong. A request is sent with the fields its row names and no others.
- **What a wall offers is said, not guessed.** `GET /healthz` says the version of qKVM
  (`version`) and the versions of this interface it speaks (`api`); the list below says since
  which version each request, and each field added later, is promised; each machine's `can`
  says what it can be asked, and the wall's `live` the form of the live line.
- **The list.** `qkvm/api_v1.json`, in the source and in every installed copy, says all of
  this for a program: each promised request with who may ask it, what it takes, the kind of
  each field of what it answers, the codes it refuses with and since which version it is so;
  the records; the codes every request may answer with, and since which version those added
  later are promised (`codes_since`); and the page's own requests by name.
  qKVM's own tests fail when a request is added, taken away or changed without the list and
  this chapter changing with it.
- **Every answer under `/api/`** carries `Cache-Control: no-store`. Every answer is JSON
  (`application/json`) but a picture and an export's file, and every refusal is
  `{"code": "...", "message": "..."}` (below), with more beside them only where its row says
  so (`by`, `unknown`, `mounted`).
- **If a `/api/v2/` ever comes**, it comes beside `/api/v1/`, which is served on as it is: for
  at least twelve months after the first release that has `v2`, and through at least two
  minor releases after it, whichever is longer. From that release on, every `v1` answer carries
  `Deprecation` and `Sunset` headers, and the day `v1` ends is said here and in that release's
  changelog. `v1` goes only in a minor release, never in a fix release.
- **A wall can be held to all of this** by a program, reading only:
  [Checking a wall](#checking-a-wall).

### Who may

Three roles, each including the ones below it: admin, operator, viewer. Three ways in:

- **A person**, with an account: `POST /api/v1/login`, which answers with the cookie
  `qkvm_session` (HttpOnly, SameSite=Strict, Secure over HTTPS), to be sent with every
  request. Every request that changes something (anything but GET) then has to carry the
  header `X-QKVM: 1`, and no `Origin` of another host; without it: 403 `forbidden`.
  From 0.5.0 on, a program can be signed in without the password, through the person's browser:
  `POST /api/v1/handoff/begin` answers with the `id` to open the wall's page with
  (`/#handoff=<id>`), the person signs in there and types the code the program shows, and
  `POST /api/v1/handoff/poll` answers with the same cookie, once. The code is never sent: the
  program works it out, and so does the wall. It is the HMAC-SHA256 with the verifier as the key,
  over `qkvm-handoff-1`, the `id` and the `wall` that was sent, a line feed between each two;
  taken as one number, the highest byte first, modulo 20 to the power of 8; and written with eight
  digits to the base of 20, the highest first, by the letters `BCDFGHJKLMNPQRSTVWXZ` (`B` is 0),
  with a dash after the fourth.
- **A script**, with a token an admin made (see above): `Authorization: Bearer qkvm_...`
  with every request, no cookie and no `X-QKVM` header. It is a viewer or an operator, never
  an admin, and has no account of its own to change or to sign out of.
- **A wall screen**, with its link: `POST /api/v1/display` with the key behind `#key=`,
  which answers with the cookie of a viewer that is not a person (`"token": true`).

Bodies are JSON with a `Content-Length` (sent chunked: 411 `length_required`), at most 64
KiB (413 `too_large`), except the two that carry a file. A field that is wrong is answered
422 `invalid`, and the message names the field and the rule, never the value. A field the
request does not need is left out.

### Errors

Every refusal is `{"code": "...", "message": "..."}` with a status that fits. `code` is one
word, for a program; `message` is a sentence fit to show to a person. Every code the wall
answers with is listed in `words.json` (see [Clients and versions](#clients-and-versions))
with the statuses it comes with; the ones the requests below answer:

| Status | Codes | Whose fault |
|---|---|---|
| 400, 408 | `disconnected` (the body was not sent in full), `timeout` (it took too long to arrive) | the request |
| 401 | `unauthorized` (sign in first; in the middle of things: the session ended, sign in again and do not loop), `bad_password`, `bad_code`, `code_required`, `bad_key`, `bad_recovery` | the session |
| 403 | `forbidden` (the header), `not_allowed` (the role, or a token), `totp_required` (set the second step up first), `suspended`, `stopped` (whoever asked lost the right while it was under way), `denied` (a program's sign-in through the browser was turned away there; since 0.5.0) | |
| 404 | `not_found` (also: a machine this account was not given; an address nothing is served at), `no_picture`, `no_console`, `no_live` (no live picture of this machine), `no_virtual_media` (no `media` in its `can`) | |
| 405 | `method_not_allowed`: the address is served, by another method, which `Allow` names. Only an admin meets it, and an address nothing is served at: to anybody else either is 403 `not_allowed` | the request |
| 409 | `busy` (something else is being done to that machine), `changed`, `moved` (a change of a machine's virtual media picked from a list of another machine: its tile was edited to another address, or another machine, since), `machine_changed` (an action or a live picture asked for the machine a tile was at when it was looked at, its `target`, and an edit has put another machine under the tile since: nothing was sent; since 0.4.0), `input_changed` (keys or text asked for the computer on one input of a KVM with several, its `input`, and the KVM, asked right before they were to go, showed another on screen or did not say which: nothing was sent; since 0.4.0), `duplicate` (an image of that name is there already), `no_text`, `in_use`, `console_held`, `enabled`, `not_enabled`, `not_started`, `not_initialized`, `not_yet` and `other_address` (the page a program is signed in on: the program has not asked yet; it is connected to another address than the page's, and the person has not said that they know it), `no_second_step`, `no_password` (the account has no password here: it is signed in by the identity proxy), `same_host` (a device's page on a host name qKVM is looked at under), `unknown_kind` (a tile of a kind of machine this version does not know, kept from a later version: nothing is sent to it; it can be removed) | the state of things |
| 411, 413 | `length_required` (a body sent without its length), `too_large` (a body over 64 KiB, a file over what a file may be, an image over 16 GB) | the request |
| 422 | `invalid`, `name_required`, `code_refused` (a KVM did not take the two-factor code typed for it; since 0.6.0); for a file: `not_a_file`, `damaged`, `newer`, `passphrase_needed`, `wrong_passphrase`, `too_large` | the request |
| 429 | `rate_limited`, with `Retry-After` in seconds, which is meant (422 from an add or an edit whose two-factor code is held back, with `Retry-After` too); `busy` (too many passwords being checked at once: try again shortly) | |
| 500, 501 | `internal` (the details are in the wall's log); `missing_driver` (a JetKVM, where the Python that runs qKVM lacks the aiortc package qKVM is installed with) | the wall's |
| 502 | the device's: `unreachable`, `dropped`, `auth_failed`, `code_needed` (a KVM that asks for a two-factor code, and qKVM has no session on it: nothing was sent, and a person types one; since 0.6.0; 422 from an add or an edit), `no_password`, `not_set_up`, `cert_mismatch`, `cert_invalid`, `plain_only`, `https_only` (a KVM whose plain address sends everybody on to HTTPS at the same host, which is said and not followed; 422 from an add or an edit), `another_machine` (another machine answers at the address than the one the tile was added for, a PC with Intel AMT by its PlatformGUID, a JetKVM by its own number (which it says once signed in), a server by its UUID and its controller's, or has its guest's number on its Proxmox, by the guest's SMBIOS UUID: nothing was sent; 422 from an edit), `bad_response`, `action_failed`, `console_time_up` | the device |
| 503 | `no_stream` (not yet: ask again), `no_sign_in` (the device answers, and does not sign qKVM in; 422 from an add or an edit, with `Retry-After` where the KVM's own lockout is known), `locked` (qKVM cannot open the saved passwords just now), `busy` (no memory to check a password with), `no_video` (no picture can be made on the computer qKVM runs on: no video worker can start there, and the message says why; the same for every machine whose picture qKVM makes itself, and `GET /healthz` says `"video": "unavailable"` meanwhile. A worker that only takes long to start is `no_stream` until three in a row do) | |
| 504 | `timeout`: no answer from the device | |
| 507 | `not_saved`: the change could not be written down (a full disk), and was taken back | the wall's disk |
| 507 | `no_space`: an image larger than the space free on the device's own storage | the device's |

After an action, `unreachable` and `no_stream` mean that nothing was sent; `timeout` and `dropped` mean
that the request went out and its answer did not come, or came broken: **it may have been done**, so do
not offer a blind retry of a power button for either. Every request may answer, beside what its row
names: `unauthorized`, `not_allowed`, `forbidden` and `totp_required` (who may); `invalid`, `too_large`,
`length_required`, `disconnected` and `timeout` (400, 408: the body did not arrive in full, or in time)
(the request); `internal` (the wall's); `rate_limited` and `busy` (429, 503) wherever a password is checked;
`no_password` (409) wherever one's own password is asked for of an account that has none here; `not_saved`
wherever something is written down; `locked`; and the device's own wherever a device is asked, `in_use`
(409), `missing_driver` (501) and `no_video` (503) among them.

### The requests

`*` marks what a request must have. "A person": not a token.

| Request | Who | Body | Answers |
|---|---|---|---|
| `GET /healthz` | nobody | | `status` ("ok"), `version`, `api` (the versions spoken: `["v1"]`), `page` (a mark of the page's own files, of no use to another program), `locked` (true: restarted with `--locked-start` and nobody has signed in since, so it reaches no device); from 0.4.0, `video` ("unavailable", there only then: no picture can be made on this computer, as `no_video` says on the tiles, with why); from 0.6.1, `listening` ("not everywhere", there only then: an address qKVM is to listen on cannot be listened on at the moment, and it goes on trying; which one and why is in its log). Never refuses |
| `GET /api/v1/session` | nobody | | `initialized` (false: nobody has set this wall up, which is done on its page), `authenticated`, `user` (the account, below, or null), `ask_name` (true: more than one account, and signing in needs the name), `recovery` (a recovery key exists), `recovery_created` (to an admin: when, in seconds since 1970; otherwise null), `setup_code_required`, `min_password`, `unlocks_at_start`; from 0.5.0, `handoff` (true: a program can be signed in through the browser just now; the wall is set up and not locked). Started with `--sso-header`: `sso` (`on`, `name`, `known`), and whoever the proxy signed in is signed in here by this answer, cookie included |
| `POST /api/v1/login` | nobody | `password`*, `name` (where `ask_name`), `code` (where asked for), `remember` (30 days) | `ok`, `user`, and the cookie. 401 `bad_password`; 401 `code_required`: the password was right and the account has a second step, send the same request again with `code`; 401 `bad_code`; 403 `suspended`; 409 `not_initialized`; 409 `no_second_step` (the key of the account's second step does not open any more: `qkvm --disable-2fa` where qKVM runs); 422 `name_required`; 429 `rate_limited` |
| `POST /api/v1/handoff/begin` | nobody | `challenge`* (SHA-256 of a verifier the program keeps, in base64url without padding: PKCE's S256), `wall`* (the address the program is connected to, as a browser writes the one of a page: `https://kvm.example.org`, `http://[2001:db8::7]:8787`; small letters, no port that is the scheme's own, nothing after it, 300 letters at the most) | From 0.5.0: a sign-in through the browser. `id` (43 characters: the page is `/#handoff=<id>` at the wall's address), `expires_in` (seconds the code can be typed in: 300; the program works the code out and shows it, as said above, and never puts it in the link), `interval` (seconds between two polls), `at` (null, or the address to open the page at instead: where the identity provider sends people back to). 409 `not_initialized`; 503 `locked`; 429 `busy` (20 of one address under way, an IPv6 /64 counting as one; 100 of one IPv6 /48; or 1000 in all) or `rate_limited`, with `Retry-After` |
| `POST /api/v1/handoff/poll` | nobody | `id`*, `verifier`* (43 to 128 of `A-Z a-z 0-9 - . _ ~`) | From 0.5.0, the first one at once after the beginning, as nobody can say yes before it: `state`. "waiting", with `left` (seconds); or, once, "signed_in" with `user` and `lasts` (seconds this sign-in lasts at the most), and the cookie: to be fetched within 60 seconds of the code being typed. 404 `not_found` (run out, handed over already, qKVM restarted, or not this one's `verifier`: never told apart); 403 `denied` (turned away in the browser, or five wrong codes); 403 `stopped` (the browser's sign-in ended before this one was fetched); 503 `locked`; 429 `rate_limited` (asked again within a second). All but the last are final |
| `POST /api/v1/logout` | viewer, a person | `scope`: "this" (default), "others" (the account's other sessions), "all" | `ok`; the cookie is cleared, except for "others". 507 `not_saved`: signed out all the same, and a restart may undo it |
| `POST /api/v1/password` | viewer, a person | `current`*, `new`* (10 to 256 characters) | `ok`; the account's other sessions end. 401 `bad_password`; 409 `no_password`; 409 `changed` (the account was changed while its password was checked: nothing was done) |
| `POST /api/v1/totp/begin` | viewer, a person | `password`* | `secret` (the key, in groups of four), `uri` (`otpauth://...`, for a QR code), `qr` (that code drawn, a text per row, "1" for a dark module). 409 `enabled`; 401 `bad_password` |
| `POST /api/v1/totp/enable` | viewer, a person | `code`* (from the app, for the key just shown) | `ok`, `user`, `recovery_codes` (ten one-time codes, shown this once); the account's other sessions end. 409 `not_started`; 401 `bad_code` |
| `POST /api/v1/totp/codes` | viewer, a person | `password`* | `ok`, `user`, `recovery_codes` (ten new ones; the old stop working). 409 `not_enabled`; 401 `bad_password`; 409 `changed` (as for `/password`) |
| `POST /api/v1/totp/disable` | viewer, a person | `password`* | `ok`, `user`. 401 `bad_password`; 409 `changed` (as for `/password`) |
| `POST /api/v1/recover` | nobody | `recovery_key`*, `new_password`*, `name` (where there are several accounts) | `ok`; every session of that account ends. 401 `bad_recovery`; 409 `not_initialized`; 422 `name_required`; 429 `rate_limited` |
| `POST /api/v1/display` | nobody | `key`* | `ok`, `user` (`token` true), `expires` (when the link runs out, in seconds since 1970; null: when it is taken back), `expires_in` (how many seconds that is from now, by the wall's clock: a screen counts those, whatever its own clock says; null as for `expires`), and the cookie. 401 `bad_key`: the link was taken back or has run out |
| `GET /api/v1/about` | viewer | | `version`, `licence`; to an admin also what it runs on: `python` (its version), `system`, `libraries` (each `name`, `version`, `licence`) |
| `GET /api/v1/wall` | viewer | | `interval` (seconds between two pictures of a tile, as set for this wall), `live` (the form of the live line this qKVM speaks, as a number: 2; a program that speaks another form asks for no live picture, see [Live view and control](#live-view-and-control)), `devices` (the machines this account may see, each as below). Never waits for a device |
| `GET /api/v1/status` | viewer | | by device `id`, how each is (below), from what is known: it waits for no device, except up to a second and a half for one's very first look |
| `GET /api/v1/devices/{id}/history?what=summary&since=&until=&limit=&every=` | viewer | | what the wall saw of the machine, kept beside the settings (the chapter [History](#history)). `what`: "summary" (default), "states", "samples" or "events"; `since` and `until` in seconds since 1970 (left out: the last week, for samples the last day); `limit` 1 to 5000 (1000 left out); `every` 0 to 86400: samples averaged over spans of that many seconds. A summary: `since`, `until`, `first_seen`, `last_seen` (seconds since 1970, or null), `state` and `power` ("on", "off", or null) as last seen, `watched`, `online`, `answering` (seconds of the window), `share`, `answering_share` (online, and answering, over watched; null where nothing was seen), `changes`, `events` (how many in the window), `sensors` (the names of its readings of the last day). The rest: `since`, `until`, `rows` (oldest first; a state `t`, `state`, `code`; an event `t`, `kind` ("pressed": a power button pressed from the wall, "power": a change of power state seen), `what`, `ok` (null: nobody heard how it went), `note`; a sample `t`, `sensor`, `unit`, `value`), `more` (the page was cut: narrow the window), and for samples `every`; with `every` given, `series` in place of `rows`, one per sensor: `sensor`, `unit`, `points` of `[t, average, min, max]` (a sensor whose series does not fit whole is left out). 404 `not_found`; 503 `busy` (three reads at once are answered, from everybody together, and one at a time of each account or token, whose next waits its turn for eight seconds at the most and, after a read, as long again as that read took; `Retry-After` says when); 503 `history_unavailable` (the file is being opened or replaced, or brought up to date for longer than three seconds, or the read took too long) |
| `GET /api/v1/devices/{id}/snapshot?w=640&age=1` | viewer | | the screen as `image/jpeg` or `image/png`, with `X-KVM-Signal` 1 or 0 (0: a placeholder, the computer shows nothing) and `Cache-Control: no-store`. A still kept between sessions (a PC with Intel AMT whose tile is only shown) carries `X-KVM-Still: 1` and `X-KVM-Age: <seconds>`, how old the still is. `w`: the width wanted, 1 to 16384 (the source's own is never exceeded); `age`: how old, in seconds, the frame may be (0 to 3600; viewers asking within that window share one frame); `target` (since 0.4.0: the machine's `target` as the client has the tile; left out or empty, it is not asked). 404 `not_found`; 404 `no_picture` (a server whose controller gives none); 503 `no_stream` (not yet: ask again); 409 `machine_changed` (the tile is at another machine than `target` names: nothing was asked of either, and the wall is to be fetched again); 409 `in_use` (a JetKVM whose one viewer is somebody else; a PC with Intel AMT whose KVM another viewer has, since 0.4.0); the device's |
| `POST /api/v1/devices/{id}/live?target=...` | viewer | `{}`; `target` (since 0.4.0: the machine's `target` as the view that opens the line shows it; left out, it is not asked) | `v` (the form of the live line this qKVM speaks: 2), `ticket` (a pass for one live line to this machine, good for half a minute and for one use: 16 to 200 letters, digits, `-` or `_`; it is in no log, and is not to be kept). The pass is for the machine the tile is at as it is given: once an edit of the tile has put another connection in its place (another address, another machine, or only another name), it opens no line, which is told `bye` `gone`, as a line open by then is. A viewer, a wall screen and a token may ask, and may watch; taking keyboard and mouse over the line takes an operator or an admin, by cookie or by token. 404 `not_found`; 404 `no_live` (a server whose console is not read: `live` is not in its `can`); 409 `machine_changed` (the tile is at another machine than `target` names: no pass is given); 429 `busy` (this account, token or wall screen has 32 live lines open, the passes it has not used counted with them; or the wall 256 passes out: `Retry-After`); 503 `locked` |
| a WebSocket at `/api/v1/devices/{id}/live` (`GET`, upgraded) | by the pass | the first message, text: `{"t": "hello", "v": 2, "ticket": "...", "video": ["h264", "jpeg"], "max_w": 1920, "max_fps": 30}` | the live line: the machine's picture down, keyboard and mouse up, with the messages [Live view and control](#live-view-and-control) lists. It carries no cookie, and is asked for from the address the pass was given to. A line whose first message is not a pass this qKVM gave for this machine is told `{"t": "bye", "code": "no_pass", "message": ...}` and closed; one from a page of another host, or for a host this wall does not answer to, is refused 403 before anything is read |
| `GET /api/v1/actions` | operator | | `actions`: each `id`, `name`, `kind` ("keys" or "text"), `keys`, `enter`, `danger`, `changed` (how often it was edited). Never the text a saved action types |
| `GET /api/v1/devices/{id}/wol?target=...` | operator | `target` (since 0.4.0, in the address: the machine's `target` as the menu that lists was opened for it; left out or empty, it is not asked) | `targets`: each `mac`, `name` (what the device calls it, which a KVM fills with the address where it has no name; empty where it has nothing). A machine without `wol` in `can` answers an empty list. 404 `not_found`; 409 `machine_changed` (the tile is at another machine than `target` names: nothing was asked of it); the device's |
| `POST /api/v1/devices/{id}/actions` | operator | `action`*, and what that one needs (the table below); `batch` (any id of letters, digits and "-", up to forty: ties several requests together as one act in the activity log); `target` (since 0.4.0: the machine's `target` as the person saw it when they were asked, which [Doing something](#doing-something) says more of; left out, it is not asked); `input` (since 0.4.0: on a KVM with several inputs, the status's `ports.active` as the person saw it, for keys, text, `ctrl_alt_del` and a saved action; left out, it is not asked); `one_input` (since 0.4.0: `true` instead of `input`, for the same actions, where the status said neither `several_inputs` nor `ports`; left out, it is not asked) | `ok`, `note` (null; or "already on", "already off" for a server that was so; or "pressed, but its power light stays out", "held, but the computer is still on", "pressed; its board has not said since", "pressed; not seen: its connection ended" (the tile was edited or removed, or the wall locked itself; and "held; ..." of the same) for a KVM's power button whose change its board did not show: it was pressed). 404 `not_found` (also: the saved action is gone); 409 `busy` (with `by`, the name of whoever has the machine's keyboard and mouse over a live line, where that is why: an account's, or a token's with "(token)"; to an admin in person the message adds that they can take them over in the live view: an action never takes over by itself); 409 `conflict` (it waited for the last holder of the keyboard to be let go of, and meanwhile the tile was changed or taken off the wall: nothing was sent); 409 `changed` (the saved action was edited since it was listed); 409 `machine_changed` (the tile is at another machine than `target` names: nothing was sent); 409 `input_changed` (keys or text, and the KVM, asked right before they were to go, shows another input than `input` on screen, or does not say which; or a machine that has no inputs to choose from; or, with `one_input`, a KVM qKVM knows has several inputs, or may have several where its inputs are not known at the moment (the status's `several_inputs` without `ports`), or whose switch, asked right before they were to go, answers anything but kvmd's own word that it has none within two seconds of a connection; with `input` too, where its switch says it is not in step; or where they could not leave within half a second of that answer: nothing was sent); 409 `no_text`; 403 `not_allowed` (a token and a saved text); 403 `stopped`; 422 `invalid` (also: an action this machine cannot do; `input` and `one_input` both); 502 `action_failed` (the device refused); 504 `timeout` and 502 `dropped` (it may have been done); the device's. Every action is written to the activity log with the account; keys and text with the input they named (`input`, counted from 1 there) or `one_input` (since 0.4.0), and one refused for its input before anything went, as the KVM's own refusal is (`action_failed`, in its words). Never the text that was typed |
| `PUT /api/v1/devices/{id}/view` | operator, a person | `view`*: "health", "stills" or "live"; `target` (since 0.4.0: the PC's `target` as the person saw it, as for an action; left out, it is not asked) | which of its three views a PC with Intel AMT is in (see [Intel AMT](#intel-amt)): `ok`, `amt_view` (as it is now). In effect at once; each change is written to the activity log (`amt_view_changed`, with `view` and `was`), and one that changes nothing is not. 403 `not_allowed` (a token: it changes no setting of a tile); 404 `not_found`; 409 `machine_changed` (the tile is at another machine than `target` names, a PC or not: nothing was changed); 422 `invalid` (no PC with Intel AMT, where `target` names the machine it is at or none); 507 `not_saved` |
| `POST /api/v1/devices/{id}/console?target=...` | operator, a person | `{}` | `url`: a way into a server's own console, signed in, good for one use, for the browser of whoever asked; it is in no log, and is not to be kept. `target` (since 0.4.0, in the address: the machine's `target` as the person saw it, as for an action; left out, it is not asked). 403 `not_allowed` (a token); 404 `not_found`; 404 `no_console` (no such way in from this device); 409 `machine_changed` (the tile is at another machine than `target` names: nothing was asked of it); 409 `same_host` (the browser reaches the device by a host name qKVM is looked at under, the one this request came by or one in `allowed_hosts`: it would hand the device its sign-in to qKVM, and nothing is asked of the device); the device's |
| `POST /api/v1/devices/{id}/code` | operator, a person | `code`* (the six digits the KVM's authenticator app shows; blanks in them are left out), `target` (the machine's `target` as the person saw it, as for an action; left out, it is not asked) | since 0.6.0: signs the wall in to a KVM that needs a two-factor code (`code_needed`): `ok`, by this code, or because somebody else's was taken first, and then this one was not sent. The code is sent once and kept nowhere. Waits for the KVM, up to 25 seconds. 403 `not_allowed` (a token); 403 `stopped` (whoever asked lost the right meanwhile: not sent); 404 `not_found`; 409 `machine_changed` (the tile is at another machine than `target` names: not sent); 409 `not_offered` (this machine is not set to ask for a code); 409 `busy` (another code is being tried on it at this moment); 422 `invalid` (not six digits: not sent); 422 `code_refused` (the KVM did not take it, and does not say whether the code or the saved password is wrong: ask for the next one); 429 `rate_limited`, with `Retry-After` (five were not taken within ten minutes: not sent); the device's, where 503 `no_sign_in` with `Retry-After` is a lockout of the KVM's own, told by the code that met it (which was sent) and by each one after it (not sent). Where the code went out, the message says so: with `timeout`, `dropped`, `bad_response` and `https_only`, that it may have been used and the next one is to be typed |
| `GET /api/v1/devices/{id}/media?target=...` | admin, a person | `target` (since 0.4.0, in the address: the machine's `target` as the box that lists was opened for it; left out or empty, it is not asked) | what can be mounted on the machine, asked of it now: `images` (each `id`, the only thing a mount names, `name`, `where` (for a virtual machine on Proxmox, the storage; null on a KVM's own and a server's), `size` in bytes or null, `partial` (an upload of it was cut off: only to delete; a JetKVM's keeps its name with `.incomplete`), `sha256` (where qKVM carried it there and it is still that image, else null)), `unseen` (a sentence for each place whose images could not be listed, in the device's words: a storage the token may not read), `left_out` (how many entries were no image qKVM passes on to the device), `notes` (sentences of what stands against a change now: a KVM's File Sharing on, its drive offline or busy), `space` (a KVM's own storage: `free` and `size` in bytes; null elsewhere), `mounted` (what is in its drive now, as the status's `media` below, or null), `uploading` (an upload to it under way, as `GET .../media/upload` says it, or null), `listed` (the machine this list was made of: a mark of the address it is spoken to at and of what it is known by there, which a change sends back) and `offers`, by what the last look at the machine found: `drives` (what an image goes in as: "cd", read-only; "flash", a kvmd KVM's USB flash drive; "disk", a JetKVM's, read-only), `writable` (of `drives`: those an image may be mounted writable in, where that is chosen), `boot` (how it can be told to start from it: "once", "until_unmounted"; none on a KVM), `restart` (it can be restarted from here: a KVM with a power board too), `upload` (images are carried through qKVM to it), `delete` (images can be deleted from it), `drops_input` (a mount or an unmount drops its keyboard and mouse for a moment), `where` ("proxmox": the images are on the storages of its node; "device": on the KVM's own storage; "qkvm": a server's, in the folder qKVM serves them from); and for a server `served_from` (the wall's address as its controller reaches it, or null where there is none). 403 `not_allowed` (a token); 404 `not_found`; 404 `no_virtual_media`; 409 `machine_changed` (the tile is at another machine than `target` names: nothing was asked of it, and its list, whose `listed` a change would carry, is not handed out); 502 `another_machine`; the device's |
| `POST /api/v1/devices/{id}/media` | admin, a person | `image`* (an `id` as listed), `machine`* (the machine's name, as the confirmation named it), `listed` (`listed` of the `GET .../media` the image was picked from: the change is refused where the tile's machine is no longer that one, its tile edited to another address or another machine meanwhile; left out, as by a client before 0.3.2, it is not asked), `drive` (of the offer's `drives`; "cd", the default), `writable` (true: the machine may change what is on it; only for a drive of the offer's `writable`; false, the default), `boot` ("none", the default: its boot order is left as it is; "once": it is restarted now to start from the image, and its boot order is as before for every start after; "until_unmounted": it starts from the image from its next start until it is unmounted), `restart` (true: restart it now, with "until_unmounted"; "once" always restarts; on a machine that cannot be told to start from it, a KVM, with `boot` "none": its reset button, its power button where it is known to be off, for its boot menu to find the drive). A restart of a virtual machine stops it at once and starts it again | the image is put in its drive, read-only: `ok`, `note` (null, or a sentence: a CD-ROM drive added where there was none, which a running guest has from its next start; how it starts), `mounted`. 409 `moved` (the tile's machine is not the one `listed` names any more: nothing was done, and nothing was asked of either machine); 409 `changed` (the machine is called otherwise now, the image is no longer listed, or its settings were changed on the device meanwhile: nothing was done); 409 `busy` (as for an action; with a restart also while somebody has its keyboard and mouse over a live line, with `by`); 409 `changed` also where another image is in a KVM's drive (unmount it first), or the image is not there whole, or a KVM with several inputs shows another computer than when it was asked, or does not say which (since 0.6.1: nothing was connected); 409 `busy` where another image is in a server's drive; 409 `action_failed` (no CD-ROM drive and no place for one, a boot order the wall does not read; a KVM's File Sharing on, its drive offline; a KVM that did not mount it as asked, which has it taken out again; no address servers reach the wall at, a server's controller that takes HTTPS alone while the wall is reached over plain HTTP, another tool's boot override); 502 `action_failed` (a server's controller did not mount it: in its words); 422 `invalid` (a drive it has not got, writable where that is not offered, a way of starting it cannot do, a restart with `boot` "none" where it can be told to start from it, a restart where it has no power board); 504 `timeout` and 502 `dropped` (it may have been done); 502 `another_machine`; the device's. A refusal after the image was put in says so: `"mounted": true`. Its `message` says that the machine was not restarted, or not started from it, only where that is certain; after a `timeout` or `dropped` it says that this is not known, unless qKVM knows that no restart went out. Every mount, and every start or restart from it, is in the activity log with the account, the machine, the image, the drive, and its SHA-256 where qKVM carried it there |
| `POST /api/v1/devices/{id}/media/unmount` | admin, a person | `image`* (`image` of `mounted`, as the confirmation named it), `machine`*, `listed` (as for a mount) | the drive is emptied, and the boot order put back where it was set to start from the image from here: `ok`, `note` ("nothing was mounted"; or what is left of the boot order), `mounted` (null). 409 `moved` (as for a mount); 409 `changed` (another image is in the drive now, or the machine is called otherwise: nothing was taken out); 409 `busy`; 502 `another_machine`; the device's. In the activity log as a mount is |
| `POST /api/v1/devices/{id}/media/upload?name=...&machine=...&listed=...` | admin, a person | the image itself as the body, its length said (`Content-Length`, 16 GB at the most); `name`* (what it is called on the device), `machine`* (as the confirmation named it), `listed` (as for a mount) | the image carried into the device's own storage (an offer with `upload`), streamed as it comes and hashed on its way, kept nowhere on the wall: `ok`, `image` (as `GET .../media` lists it: `id`, `name`, `where`, `size`, `partial`, `sha256`), `sha256`. 409 `moved` (as for a mount, before a byte is read); 409 `changed` (the machine is called otherwise); 409 `duplicate` (an image of that name is there); 409 `busy` (another upload to it under way, its drive busy); 411 `length_required`; 413 `too_large` (over 16 GB, refused before a byte is read); 422 `invalid` (a name of characters qKVM does not hand on, an empty body, a machine without uploads); 507 `no_space`; 400 `disconnected` (cut off, gone quiet for a minute) and 403 `stopped` (the account may no longer); the device's. What a refused or cut-off upload wrote is removed from the device, where it allows that; the answer says where it could not be. In the activity log with the account, the machine, the image, its size and its SHA-256 (one that failed: how much of it came) |
| `GET /api/v1/devices/{id}/media/upload` | admin, a person | | the upload under way to the machine: `uploading` (`name`, `size`, `sent` (bytes carried to the device so far), `by`, `at`), or null. Nothing is asked of the device for it |
| `POST /api/v1/devices/{id}/media/delete` | admin, a person | `image`* (an `id` as listed), `machine`*, `listed` (as for a mount) | the image deleted from the device's own storage (an offer with `delete`): `ok`, `note` (null; "it was not on the KVM any more"). 409 `moved` (as for a mount); 409 `busy` (it is mounted, or being uploaded); 409 `changed`; 422 `invalid`; the device's. In the activity log as a mount is |
| `PUT /api/v1/wall/order` | admin | `ids`* (device ids, first to last; the rest keep their order after them) | `ok`, `ids` (the whole order, as it is now, for every browser). 507 `not_saved` |
| `POST /api/v1/devices/remove` | admin | `ids`* (1 to 5000 device ids, within the 64 KiB a body may have; one given twice is one machine) | takes every one of them off the wall, or none: `ok`, `removed` (their ids, in the wall's order). Each one's saved password and history go with it, and each gets a line of its own in the activity log (`device_removed`), as one removed on its own does. An action on its way to one of them is answered as one cut off by an edit of the tile (it may have been done), and a live line to one is told `gone`, the keys it held let go of first. 404 `not_found` with `unknown` (the ids that are not on the wall: nothing was removed); 507 `not_saved` (nothing was removed, and nothing on them was cut off) |
| `GET /api/v1/tokens` | admin | | `tokens`: each `id`, `name`, `kind` ("api" or "display"), `role`, `devices` (ids, or null for all), `groups`, `created`, `expires` (null: never), `used` (null: not yet). Never the token itself |
| `POST /api/v1/tokens` | admin | `name`*, `kind` ("api" default, "display"), `role` ("viewer" default, "operator"; never admin), `devices` (ids; null: every KVM), `groups` (names: every KVM in them, now and later; without `devices`, these alone; both left out: every KVM), `days` (1 to 3650; left out: until taken back) | 201 `token` (shown this once), `record` (as listed). 507 `not_saved` |
| `DELETE /api/v1/tokens/{id}` | admin | | `ok`; a screen showing with it goes dark. 404 `not_found` |
| `POST /api/v1/export` | admin, a person | `password`* (the account's own, again), `parts`* (of "devices", "actions", "alerts", "wall", and since 0.4.0 "signin": signing in through an identity provider, its client secret only in an encrypted file), `passphrase` (10 characters or more: an encrypted file with the passwords in it; empty: a plain file without them) | the file as `application/json` with a `Content-Disposition` name (`qkvm-<date>.qkvm` or `.json`), and the header `X-QKVM-Not-Opened`: how many saved passwords or texts are not in it because they do not open any more. 401 `bad_password`; 422 `invalid`, `too_large` (more in the wall than a file holds); 503 `locked` |
| `POST /api/v1/import/read` | admin, a person | `file`* (its text), `passphrase` (of an encrypted one) | what the file holds, changing nothing: `encrypted`, `secrets` (a plain file with passwords in it), `made` (seconds since 1970, 0 where it does not say), `program` (the version that wrote it), `devices` (null where the file has no such part; else each `name`, `host`, `kind`, `group`, `password` (whether one is in the file), `tls`, `open_url`, `new` (this wall would take it), `same_as` (the name of the tile here that is the same device, or empty)), `actions` (null, or each `name`, `kind`, `keys`, `text` (of the new ones; what a button will type is read before it is taken), `enter`, `danger`, `new`), `alerts` (null, or `enabled`, `address` (the file names one), `host` (of that address), `format`, `kinds`, `destinations` (each `kind`, `name`, `host`, `private`; the first is the one `address`, `host` and `format` speak of)), `wall` (null, or `interval`, `update_check`), `signin` (since 0.4.0, there where the file has it: `enabled`, `name`, `issuer`, `client_id`, `password` (whether the client secret is in the file), `roles` (each `group` and the `role` it gives), `anyone`, `domain`, `private`), `left_out` (a sentence for each entry that did not pass). 422 `not_a_file`, `damaged`, `newer`, `passphrase_needed`, `wrong_passphrase`, `too_large` |
| `POST /api/v1/import` | admin, a person | `file`*, `passphrase`, `take` (which parts, of the five; left out: the file is read and nothing is taken) | what was taken: `devices`, `actions` (how many were added), `alerts`, `wall` (whether they were replaced), `signin` (since 0.4.0, there where it was taken: true; it is taken in switched off), `left_out`. 422 `not_a_file`, `damaged`, `newer`, `passphrase_needed`, `wrong_passphrase`, `too_large`; 503 `locked`; 507 `not_saved` |
| `GET /api/v1/audit?device=&limit=` | admin | | what the activity log says of one machine (the chapter [Activity log](#activity-log)): `device`* (its `id`; entries written before 0.2.0 named it only, and are found by the name it has now), `limit` (1 to 500, 100 left out; a number beyond either end is taken as that end). `entries` (newest first, at most `limit` of them), `more` (there are older ones than the last), `missing` (null; or `count`, `since` and `why`: entries the wall could not write, and so the log is not whole; or has not written yet, its disk being slow: `why` then begins with `not written yet`, and asked again in a moment they are there). Each entry: `time` (seconds since 1970), `event` (a word for what happened: `device_added`, `action`, `action_failed`, `alert`, `live_opened` and the rest; one not met is one added since), `user` (who did it: an account's name, or a token's followed by " (token)"; left out where the wall did it by itself, as an alert), `device` and `device_id` (the machine by its name at the time, and by its id: since 0.2.0); where its event has them, `action` (the action's name, as `POST .../actions` takes it), `error` and `note` (sentences: why it failed, and what else is to be known), `state` and `was` (an alert: the state the machine went into and the one it came from); and an alert of a [watched screen](#watching-a-screen) `watch` (`no_signal` or `unchanged`), `minutes`, `back` (true: it is over) and, where its picture was kept, `picture` (the stamp to ask for it by, below: digits) and `picture_at` (when the wall had that picture, in seconds since 1970). Whatever else an entry holds is as its event writes it. 503 `activity_unavailable` (the log could not be read in time: ask again in a moment); 503 `busy` (read in turns, as the history is: `Retry-After` says when). Without `device` (the whole log), with the log's other parameters, and its download, it is the page's own |
| `GET /api/v1/devices/{id}/alert-picture/{stamp}` | admin | | the picture a screen alert of the machine kept, by the `picture` of the alert's entry (above): `image/jpeg` or `image/png`, with `Cache-Control: no-store`. Only the last alert's picture of each machine is kept, for 30 days, and it goes when the machine leaves the wall. 404 `not_found`; 404 `no_picture` (no longer kept, or never of this machine) |
| `GET /api/v1/alerts` | admin | | how the wall tells of trouble (the chapter [Alerts](#alerts)): `enabled`, `has_webhook` (an address to send to is saved; it is never shown), `format` ("auto", "json", "ntfy", "slack", "discord"; where the first destination is of another kind, that kind's own name, as "teams" or "gotify"), `offline`, `no_signal`, `problem`, `recovered` (which changes are told), `link` (the wall's own address, for an alert to point at; empty: none), `paused_until` (seconds since 1970 while alerts are paused; else null), `last_sent` (when an alert last went out, or null), `last_error` (why the last one did not, a sentence, or null) |
| `PUT /api/v1/alerts` | admin | `enabled`*, `webhook` (the address; left out or empty: the saved one is kept), `forget_webhook` (true: the saved one goes), `format`, `offline`, `no_signal`, `problem`, `recovered` (each true where left out), `link` (left out: as it is; empty: none), `private` (since 0.4.0: whether the address may be a private one; left out or null: as it is) | as `GET /api/v1/alerts` answers, as saved. 422 `invalid` (an address alerts are not sent to, a link that is no address of a wall: nothing was changed); 507 `not_saved` |
| `POST /api/v1/alerts/pause` | admin | `minutes`* (0 to 10080; 0: send again from now) | as `GET /api/v1/alerts` answers. 507 `not_saved` |
| `POST /api/v1/alerts/test` | admin | | a test alert, sent at once and tried once, to the saved address: as `GET /api/v1/alerts` answers. 409 `no_webhook` (no address is saved); 502 `not_delivered` (the message says what the other end answered) |

### A machine, as the wall lists it

In `devices` of `GET /api/v1/wall`:

| Field | Is |
|---|---|
| `id` | eight hexadecimal digits: what every other request names the machine by |
| `name`, `host`, `group` | as shown on its tile; `host` is the name or address and port the wall talks to |
| `kind` | `kvmd` (GL.iNet Comet, PiKVM and alike), `jetkvm`, `redfish` (a server's controller), `amt` (a business PC's Intel AMT engine), `vnc` (a VNC server), `proxmox` (a virtual machine on Proxmox VE) |
| `picture` | false: a server, whose tile shows how it is doing where a KVM's shows a screen (it may still have a picture: `screen` in `can`) |
| `open_url` | where a browser reaches the machine's own page |
| `same_as` | other tiles that are the same machine under another address: each `id`, `name`, `host` |
| `can` | what this tile can be asked, as words (below) |
| `amt_view` | a PC with Intel AMT's only: which of its three views its tile is in, `health`, `stills` or `live` (`PUT .../view` changes it) |
| `target` | the machine the tile is at (0.4.0): 32 hexadecimal digits, a mark of the address it is spoken to at and of what it is known by there, which an action and a live picture send back. It changes where an edit puts another machine under the tile, and where what qKVM knows of the machine grows (its certificate or its number first remembered); not with a new name or group. Nothing secret is in it, and nothing can be read out of it |
| `open_in` | to an operator and an admin, where the machine has any (0.4.0): where else it is opened, by kind, `meshcentral` (the https address of its page on a MeshCentral), `rustdesk` (its RustDesk ID), `rdp` (its Remote Desktop host, and port where it is not 3389), as [Open in](#open-in) says. Plain links: nothing secret is in them |
| to an admin only | `url`, `custom_open_url`, `username`, `tls` (`pinned`, `system`, `insecure`), `fingerprint`, `has_password`, `alerts`, `fingerbot_strength` (how hard a Fingerbot paired with the KVM presses: `firm` or `light`), `no_signal_minutes` and `unchanged_minutes` (its screen watched: [Watching a screen](#watching-a-screen); 0 is off), `two_factor` (since 0.6.0: the KVM asks for a two-factor code; false for every other kind). The password is never sent to anybody |

**`can`** says what this machine can be asked: from its driver, and from what the wall last
found at the device (a power board, several inputs, a light). It is in the wall's answer
and in the status, and the status's is the fresher: a client that acts goes by that one,
and by the wall's until there is a status. No client has to guess it from the kind of
device, and none should: a server whose controller is not AMI's has a power button and no
keyboard, and a KVM without a power board has no power button either. Each word opens these requests:

| Word | Opens |
|---|---|
| `screen` | a picture: `GET .../snapshot` (a server: as long as its controller is not known to give none, which asking finds out; a PC with Intel AMT: where its KVM may be used; a virtual machine on Proxmox: while it runs; the status's `screen` says the same) |
| `keys` | `keys`, `ctrl_alt_del`, and a saved action that presses keys (a server: once its console is known to be AMI's, and while nobody at the controller's own console has it; or OpenBMC's, while its screen can be had) |
| `text` | `text`, and a saved action that types |
| `jiggler` | `jiggler_on`, `jiggler_off` |
| `power` | the power button: `atx_power`, `atx_power_long` (a KVM with a power board; a server; a virtual machine on Proxmox, where holding it stops the machine at once) |
| `reset` | the reset button: `atx_reset` |
| `fingerbot` | the power button pressed by a Fingerbot paired with the KVM: `fingerbot_power`, `fingerbot_power_long` (beside `power`, where the KVM has a power board as well) |
| `power_state` | switching on, or asking to shut down, by what is wanted: `power_on`, `power_off` (a server, which knows whether it is on; a PC with Intel AMT; a virtual machine on Proxmox) |
| `bios_setup` | `bios_setup`: start into the BIOS setup once, then switch on or restart (a PC with Intel AMT whose engine offers it; a server over Redfish whose controller allows the "BiosSetup" boot override); one machine at a time, not a bulk run |
| `wol` | `wol`, and `GET .../wol` for what the KVM has saved to wake |
| `ports` | `port` (the status's `ports` says which inputs there are and which is on screen) |
| `reboot` | `reboot`: the KVM itself, or a server's controller |
| `resume` | `resume`: a JetKVM that stepped aside for whoever opened its own page is taken up again |
| `locator` | `locate_on`, `locate_off`: a server's light to find it by |
| `console` | `POST .../console`: a signed-in way into a server's own console |
| `live` | the live picture: `POST .../live` for a pass, then the WebSocket at the same path (a KVM; a server whose console the wall reads, once that is known; a PC with Intel AMT whose KVM may be used; a virtual machine on Proxmox while it runs; a VNC server) |
| `control` | keyboard and mouse over that line: `control` with `on` true, and with `take` true to take them over (an admin in person) (a KVM; a PC with Intel AMT; a virtual machine on Proxmox; a VNC server; a server whose console is AMI's, as `keys`, or OpenBMC's) |
| `media` | virtual media: `GET .../media`, `POST .../media`, `POST .../media/unmount`, and where it is offered `.../media/upload` and `.../media/delete`, an admin's in person (a virtual machine on Proxmox; a KVM with the kvmd interface whose drive is switched on; a JetKVM) |

A word not in this list was added since: a client leaves out what it does not know. And
`can` is what the wall would send, not a promise that the machine takes it: a controller
set up without a reset of that kind still answers 502 `action_failed`.

### How a machine is

In `GET /api/v1/status`, by `id`. Any value may be null: a device that does not say is not
guessed at.

| Field | Is |
|---|---|
| `can` | as above, as of this look |
| `target` | since 0.4.0: the machine this status was found at, as the tile's `target` in the wall says it. Where it is not the `target` of the tile as a client has it, the tile was pointed at another machine since the client fetched the wall: that status is not of the machine it shows, and the wall is fetched again |
| `state` | `online`, `no_signal` (there, and its computer shows nothing; a server: switched off), `offline`, `auth` (it refuses the saved password; since 0.6.0 also, with `error.code` `code_needed`, a KVM that needs a two-factor code, which is no failure: say "Needs a code", the label in `code_states` of `words.json`), `error` (its certificate changed, it does not sign qKVM in, a server reports a critical fault, and the like: `error.code` says which), `busy` (a JetKVM whose one viewer is somebody else), `connecting` (nothing known yet) |
| `error` | null, or `code` and `message` (the message fit to show) |
| `last_seen_ago` | seconds since the device last answered; null: never |
| `video` | `signal` (true or false), `width`, `height`, `fps` |
| `usb` | `keyboard`, `mouse`: whether the computer sees them |
| `atx` | `enabled` (a power board, or a server), `power` (the computer is on; asleep counts as on; null where the board does not say, at this look), `hdd`; and on a KVM with the kvmd interface, only where the board is no witness of the power, `note`: `code` and `message` (left out otherwise, as before 0.3.2). `power_led_unwired`: the board says the power light is off while the screen shows a picture, so its power-LED wires are probably not connected (the page says neither *Power on* nor *Power off* then, and why); never on a KVM with several inputs, whose board may be another computer's |
| `fingerbot` | a KVM's: null, or, where a Fingerbot is paired with it, `battery` (percent; null until it was asked, which is once an hour) and `low` (below 25). Nothing of the computer's power comes from a Fingerbot |
| `health` | `temp` (the KVM's own, or a server's hottest processor, in degrees Celsius), `cpu`, `mem` (percent) |
| `about` | `model`, `version`, as the device says them (of a JetKVM: `JetKVM`, or since 0.6.0 `JetKVM Mini` where it says it is one) |
| `firmware` | since 0.6.0, to an admin only (left out for everybody else): null, or, where the firmware `about` names has publicly known holes, `update_to` (the version to update to, one with none of the holes the list knows, in words where it depends on the model; null where the list knows of none), `how` (a sentence) and `holes`, each `id`, `says` (a sentence), `first` (a sentence: what to do before an update; null where there is nothing), `known_as` (its public names, CVE numbers among them) and `source` (the address of the notice). Null says only that qKVM knows of none for certain |
| `ports` | null, or `active` (counted from 0) and `list` (each `name`, `signal`) for a KVM with several inputs |
| `several_inputs` | since 0.4.0, a KVM's: true where it has shown several inputs at the machine its tile is at, kept with the tile across restarts, locks and a certificate trusted anew, also while `ports` is null; let go of once its switch has said at every look for ten minutes that there is none, or when the tile is removed or pointed elsewhere (for an hour after that its switch is asked at every look); true also where qKVM cannot tell yet, until the KVM's switch answers (left out otherwise). Keys and text for it name their input ([Doing something](#doing-something)) |
| `kind` | said by a JetKVM's and a server's status; a KVM's says neither this nor `picture` (the wall says both for every tile) |
| `picture` | said by a server's status: false |

Before the first look at a device there is only `can`, `target`, `state` (`connecting`), `error` and
`last_seen_ago`; while it cannot be reached, those with `error` filled in, and `kind` (and a server's
`picture`) where the status says them at all. A server adds
`screen` (a picture of its screen can be asked for), `console` (a signed-in way into its
console can be asked for) and `server`: `power` (the controller's own word: "On", "Off" and
others), `health` ("OK", "Warning", "Critical", or null), `processor`, `processors`,
`memory_gib`, `temperatures` (each `name`, `celsius`, `ok`), `fans` (each `name`, `reading`,
`unit`, `ok`), `unwell` (the names of the sensors it is not happy with), `locator` (the light:
true, false, or null where there is none), `no_screen` (null, or the sentence why its screen
is not shown where it could be), `rfb_console` (where the controller is OpenBMC with its KVM,
the path on it of the WebSocket that carries its console as VNC, `/kvm/0`, which is where the
wall takes that server's screen from; else null).

A business PC with Intel AMT (`kind` `amt`) is said as a server is, with no temperatures, fans
or light (empty, or null), `screen` true where its screen can be had through its KVM (and
`screen`, `keys`, `text`, `live` and `control` in its `can`), else false with `no_screen`
saying why (since 0.6.0 beside a true `screen` too: what the last session tried came to, until
the next is), and one more record in `server`, `amt`: `power` (the engine's own number for the
power state, of which `server`'s `power` is the word, but for *Shutting down*, which `server`'s
`power` says from the moment the engine takes a shutdown of the wall's until the PC is seen
off, while the engine itself says nothing of it), `control` (how the engine was set up: "none",
"client", "admin", or null where it did not say), `kvm` ("enabled", "disabled", "mebx" where it
was switched off in the PC's MEBx, "absent" on vPro Essentials, which has none, or null),
`consent` (true where a KVM session needs the code the PC shows on its own screen, false, or
null), `listener` (true where the engine's redirection listener is on, which its KVM is reached
through; false, or null), `session_timeout` (the minutes after which the engine ends a KVM
session, 0 for never, or null), `make`, `model`, `serial` and `bios` as the engine says them,
`plain` (true where the wall reaches the engine over plain HTTP), `view` (its tile's view, as
`amt_view` above: in `health`, `screen` is false and `no_screen` says so, whatever the KVM is
like), and `shutdown` (since 0.4.0: what may be the matter where a shutdown of the wall's has
not come about three minutes after the engine took it; else null).

A virtual machine on Proxmox VE (`kind` `proxmox`) is said as a server is: `state` `online` while it
runs and `no_signal` while it is stopped, `atx.power` the same, no temperatures, fans or light,
`health.cpu` and `health.mem` (percent of what it was given, while it runs), `screen` true while
it runs and its console can be had (and `screen`, `keys`, `text`, `live` and `control` in its
`can`), else false, with `no_screen` saying why where it runs; in `server`, `power` ("Running",
"Paused", "Stopped"), `processor` ("vCPU"), `processors` and `memory_gib` as it was given them, and
one more record, `proxmox`: `node` (the node it is on, followed where it was moved), `vmid`,
`status` ("running" or "stopped", Proxmox's own word), `qmpstatus` (what QEMU says of it: "running",
"paused" and others) and `uptime` (seconds).

A machine with `media` in its `can` says `media`, what is in its virtual drive, to everybody who
sees it: null where nothing is (or nothing is known yet), else `drive` ("cd", "flash", "disk"), `image` (an
`id` as `GET .../media` lists it, or what the machine says is in it), `name`, `where`, `read_only`,
`first` (it starts from it first at its next start; null on a KVM, which cannot tell), `by` and `at`
(the account that mounted it from qKVM, and when, in seconds since 1970; null where that is not
known: put there on the device itself, or before qKVM was restarted), `sha256` (where qKVM carried
it there, and it is still that image; else null). A virtual machine on Proxmox says it as its
settings were last read: once a minute, and at every request of its virtual media; a KVM with the
kvmd interface as its line for events said it, or as it was asked within the last 30 seconds; a
JetKVM at every look; a server as its controller said it within the last 30 seconds, and at every
request of its virtual media (its `first` true where its boot override is "Cd", else null).

### An account

`user` in a sign-in and in the session: `id`, `name`, `role` (`admin`, `operator`, `viewer`),
`totp` (a second step is on), `must_enroll` (one is required and not set up: every request
but signing out and setting it up answers 403 `totp_required`), `sso` (signed in by the
identity proxy: there is nothing to sign out of here), `recovery_codes` (one-time codes
left), `token` (not a person: a wall screen opened with its link).

### Doing something

`POST /api/v1/devices/{id}/actions`, `{"action": "..."}` and what that one needs. The last
column says the word of `can` it takes. Any action may also say `"watching": true`: whoever
sends it has the machine's large view or live view open (a PC with Intel AMT then opens a
session to its screen before switching on, or starting into its BIOS setup, so the start shows
from the first moment). It is not heard with a `"batch"`: an entry of a bulk run comes from the
selection, not from a view.

| `action` | Does | Also give | Needs |
|---|---|---|---|
| `keys` | a key combination | `"keys": "MetaLeft,KeyL"` (names as browsers and kvmd spell them, up to eight) | `keys` |
| `ctrl_alt_del` | that one | | `keys` |
| `text` | type text | `"text": "...", "enter": true` (up to 2000 characters, US keyboard layout; on a JetKVM, the layout it says its computer uses, and 422 `invalid` before anything is typed for a character that layout cannot type) | `text` |
| `custom` | a saved action | `"custom_id": "..."`, and `"custom_changed"`: the action's `changed` as it was listed, refused with 409 `changed` if it was edited since, or edited or removed while it waited for what the last holder of the keyboard had down to be let go of (saved text is typed by people only: a token that types it could read it back off the screen) | `keys` or `text` |
| `atx_power`, `atx_power_long` | press the power button, hold it; answered once the button is let go, and where it must switch the computer on (or off) once that is seen; the KVM's refusal (a 4xx) is 502 `action_failed`, anything else that is not its yes 504 `timeout` or 502 `dropped` (it may have pressed), after which a press of the board's (or a Fingerbot's) is 409 `busy` for eight seconds and the button's hold | | `power` |
| `atx_reset` | press reset; an answer that is neither yes nor no as for the power button; on a KVM with the kvmd interface answered once its screen is seen to change, and where it is not within twenty seconds, done with a `"note"` that says it was pressed and the restart not seen, or that qKVM did not see what became of it, where it could not compare its screen (since 0.6.1; null before), or, on a KVM with several inputs, that another computer came onto its screen or its switch did not say which is on it; where the change is seen there, a `"note"` that names the input whose screen it was (see *Power* under [Using it](#using-it)); on a JetKVM, which nobody looks at after the press, always done with the `"note"` that qKVM did not see what became of it (since 0.6.1; null before) | | `reset` |
| `fingerbot_power`, `fingerbot_power_long` | a Fingerbot presses the power button for half a second, or holds it for eight, as hard as the machine's `fingerbot_strength` says; answered once the KVM has said the Fingerbot took the press and the press's own time is over (some three and eleven seconds); the KVM's refusal ("Failed to click") is 502 `action_failed`, anything else that is not its yes 504 `timeout` or 502 `dropped` (it may have pressed), after which a press is 409 `busy` for as long as that one can last; 422 `invalid` where the KVM said no Fingerbot is paired | | `fingerbot` |
| `power_on`, `power_off` | a server: switch on, or ask it to shut down; one that is so already is left alone and answers `"note": "already on"` or `"already off"` | | `power_state` |
| `bios_setup` | start into the BIOS setup once, then switch on (if off) or restart (if on); 422 `invalid` with a `"batch"` (one machine at a time); 409 `action_failed` where another boot override, or a boot option that destroys data, is already set | `"watching": true` (as for any action: see below) | `bios_setup` |
| `locate_on`, `locate_off` | a server's locator light | | `locator` |
| `reboot` | restart the KVM itself (for a server: its controller) | | `reboot` |
| `jiggler_on`, `jiggler_off` | keep the computer awake, or let it sleep | | `jiggler` |
| `wol` | Wake-on-LAN from the KVM | `"mac": "aa:bb:cc:dd:ee:ff"` | `wol` |
| `port` | show another input of a multi-port KVM | `"port": 0` | `ports` |
| `resume` | a JetKVM: take its picture back from whoever opened its own page | | `resume` |

The page asks before power, reset, a restart, and anything marked `danger`, and before
anything sent to several machines: a program should do no less. One thing at a time per
machine: while an action is on its way, a second one for the same machine is refused with
409 `busy`, whoever sends it.

**The machine it was asked for** (since 0.4.0). A tile keeps its `id` when an admin points
it at another machine, so an action sent by the id alone goes to whatever the tile is at
when it arrives. With `"target"`, the machine's `target` as the wall listed it when the
question was asked (taken then, for a menu's button that acts at a click when the menu was
drawn, and kept for as long as the question and a bulk run's turn take), it goes only to
that machine: where an edit has put another machine under the tile meanwhile, it is
refused with 409 `machine_changed`, and nothing is sent to either. The
page sends it with every action, and on that refusal says so, shows the wall anew and sends
nothing again by itself: a program should ask the person again too. Where what qKVM knows
of the machine grows meanwhile (its certificate or its number first remembered), the mark
changes as well, and the action is refused once. Left out, as by a script or a program
before 0.4.0, it is not asked: the action goes to the machine the tile is at.

**The computer on screen** (since 0.4.0). A KVM with several inputs types keys and text on
the computer on screen, so they go with `"input"`, the status's `ports.active` as the person
saw it (taken with `target`), by every action that sends keys: `keys`, `text`, `ctrl_alt_del`
and a saved action. Right before they go, after any signing in, qKVM asks the KVM itself which
input is on screen: not what its last look found. Where the KVM shows another, or does not say
(its switch does not answer), they are refused with 409 `input_changed`, and nothing is sent.
So a switch at the KVM's own buttons a moment before is no longer a way for them to reach the
other computer, and the keys must leave within half a second of its answer or they are refused
the same way (a KVM whose connections are all busy); a switch inside that half second still is. The
status says `several_inputs` of such a KVM, also while `ports` is null: the page sends `input`
with every keyboard action of it, and offers no keys, text or shortcuts while it cannot name
the input. Where the status says neither `several_inputs` nor `ports`, a keyboard action goes
with `"one_input": true` instead: the sender took the machine for one of a single input. It is
refused the same way, with 409 `input_changed` and nothing sent, where qKVM knows the KVM has
several inputs, or its switch, asked right before the keys go, answers anything but kvmd's own
word that it has none within two seconds (stock kvmd's empty switch, a GL.iNet KVM's
`UnavailableError`, its web server's 404); a machine
with no inputs to choose from (a JetKVM, a PC with Intel AMT, a server, Proxmox, VNC) takes it
as so. The page sends `input` or `one_input` with every keyboard action, never neither. Power,
reset, a Fingerbot and the rest are the KVM's own and are not bound to an input (its board
presses whatever it is wired to): neither is asked of them. Left out, as by a script or a
program before 0.4.0, they are not asked, and the keys go to whichever computer is on screen,
as before.

### Manners

- One viewer's worth of asking: the status no more often than `interval`, a picture per
  tile no more often than that, with `age` set to the interval. Asking for pictures is what
  keeps the wall connected to its devices; a program that stops asking lets a JetKVM's one
  viewer go back to whoever wants it.
- Do not ask in the background for a window nobody sees.
- 401 `unauthorized` in the middle of things means the session ended (signed out elsewhere,
  ended by an admin): sign in again, do not loop. `Retry-After` is meant.

### The page's own

These are under `/api/v1/` as well, take an admin (but for the first-run setup, which takes
nobody), and change with the page: `setup`; `devices` (adding, changing and removing one; a KVM
whose plain address sends everybody on to HTTPS at the same host is refused 422 `https_only`, with
`use`, that address, which the page offers and nothing takes by itself; but for an edit with
`force` that leaves its address, kind, certificate check, user name and password as they are,
saved as any other; since 0.6.0 with `two_factor`, whether the KVM asks for a two-factor code, as it was
where it is left out, and `code`, used once where qKVM has no session on it: 422 `code_needed` without one),
`devices/{id}/certificate` and `devices/{id}/trust` (since 0.4.0 with `target` as for an action, in the address and in the
body: 409 `machine_changed`, nothing shown or pinned, where the tile is at another machine by then), `devices/{id}/kvm` (switching a PC's Intel AMT
KVM on or off on its engine, `{"on": true}`, and since 0.4.0 `target` as for an action: 409 `machine_changed`, nothing
changed on either engine, where the tile is at another PC by then; 409 `busy` with `by` as for an action), `devices/{id}/open-in`
(a machine's "Open in" links, `PUT` with `meshcentral`, `rustdesk` and `rdp`, all at once: one left out or empty is
none of that kind; 422 `invalid` for one that is no such link, saying why; and since 0.4.0 `target` as for an action: 409
`machine_changed`, nothing saved, where the tile is at another machine by then), `discover` (with `notes`: why a
tailnet that is there was not asked; since 0.6.1 `{"networks": ["10.0.5.0/24"], "tailnets": ["tailscale", "netbird"]}` says
what to look through, and nothing sent means the main network, which is never a VPN's, and the tailnets; `GET` lists the networks there
are and says how far a search has come, `DELETE` stops your own, or with `?of=` the one of that id, whoever's it is; and `discover/count`,
`{"networks": [...]}`: how many addresses a search of them would ask, which asks nobody); `netbird` (NetBird's management API, `{"url", "token", "private"}`, as
[Over Tailscale or NetBird](#over-tailscale-or-netbird) says: its token is taken and never handed back); `proxmox` (`proxmox/guests`, `{"url",
"username", "password"}`: the virtual machines an API token may see on a Proxmox, to pick from when
adding them, and `named`, the one an address names by its ID); `actions` (saving one);
`users` (an account; `devices` and `groups` say what it may see, as for a token); `security`; `recovery`; `oidc` (signing in through an identity provider, as
[Sign in with an identity provider](#sign-in-with-an-identity-provider) says: `oidc` itself, its settings, whose client
secret is taken and never handed back; `oidc/logout`, which signs out every browser the provider signed in; and three that
take nobody, `oidc/offer` for the sign-in page's button, `oidc/begin` for its press, and `oidc/callback`, the way back from
the provider); `handoff` (the page a program is signed in on, for every person signed in, a viewer too: `handoff/look`, when and
from where it was asked, by a program connected to which address, and `handoff/answer`, the yes with the code or the no); `settings` (and `settings/media`, `{"folder", "address"}`: the folder of
images for servers and the wall's address as their controllers reach it); `backups` (their settings; `backups/key`,
which takes the admin's password and answers with a new backup key's recovery kit, that once and never again;
`backups/run`, "Back up now"; `backups/verify`, which reads the latest whole, as [Backups](#backups) says); `alerts` beyond the four requests promised
above (`alerts/destinations`, `alerts/destinations/{id}` and under it `test`, `log` and `secret`, the places alerts go,
as [Alerts](#alerts) says; every
address, key, token and password of one is taken and never handed back: a destination is shown by its host); `push` (the browsers told the alerts by Web
Push, which takes any account, for its own: `push`, `push/key`, `push/{id}`, `push/{id}/test`, as
[On a phone](#on-a-phone) says); `audit` (the activity log beyond one machine's, which is promised
above: `q`, `kind`, `before`, `since`, `until` and `user`, the whole log without `device`, and
`audit/export` to download it, as the chapter [Activity log](#activity-log) says); `metrics` (the token for
`/metrics`); `update`. And what two promised requests take beyond their rows: `big` of a picture
(`GET .../snapshot?big=1`: it is for the large view, and a PC with Intel AMT holds a session open
for it), and `take` sent to `import/read`, which is checked as for an import and not heard. A
program written against them is written against this version. Their codes are in `words.json` all
the same.

**An edit does not lift a limit it says nothing of.** Since 0.6.0 what is left out of these stays as it was:
`devices` and `groups` of an account and of an alert destination; `enabled`, `minimal`, `events`, `least` and the
three `quiet_` fields of a destination; `domain` of `oidc`; `danger` of a saved action. (Before, an edit that left
out `devices` and `groups` made the account or the destination one for every KVM.) To lift one, say so: `devices` as null is every
KVM, `events` as null every event, `domain` as "" any address. `groups` named without `devices` adds them to the
single KVMs an account or a destination has; to one that is for every KVM it says that these groups alone are
meant, as when it is made.

## Clients and versions

Anything that talks to a wall other than its own page is a client of [The API](#the-api):
a script with a token, a monitoring system, a program of its own that shows the wall. This
is what such a program goes by, so that it keeps working from one version of qKVM to the
next, and says the same things the page says.

- **Ask `GET /healthz` first.** It needs no sign-in. `api` lists the versions of the
  interface this qKVM speaks: a program written against `v1` uses it where it is listed and,
  where it is not, says so plainly (one of the two has to be updated) and sends nothing
  else. `locked` says that the wall reaches no device until somebody has signed in.
- **Within `v1` nothing is taken away** and nothing is given another meaning; fields,
  requests, states, codes and words are added. A program takes what it knows from an answer
  and leaves the rest. A state, a code or a word it has not met is one that was added since:
  a code is shown as a problem, with the sentence the wall sent for it; a word in `can` is
  left out.
- **What a machine can do comes from the wall**, in `can`, never from its kind: see
  [The API](#the-api). A new kind of device brings new words, and a program that goes by
  `can` shows the right buttons for it without having heard of it.
- **The words are one file.** `words.json`, in the source at `qkvm/static/words.json` and
  served by every wall at `/static/words.json`, holds the states and what the page says for
  each (`states`; and `server_states`, for a server, whose "no signal" is "powered off"; since 0.6.0 also
  `code_states`, by the code of the trouble, read before both: `code_needed` is "Needs a code"), a
  device's trouble by its code and the state a tile shows it under (`codes`), every code the
  wall refuses a request with and the statuses it comes with (`refusals`), the kinds of
  device and their names (`kinds`), and the words of `can` with a label for each. The page
  reads it as it starts; another program is built from it, or checked against it when it is
  built, so that no two programs call one thing by two names. A test of qKVM's own fails when
  the page or a driver uses a word the file does not have.
- **What the page does beyond this** (setting a wall up, its settings, accounts, the
  browsers told the alerts by Web Push, updates) is the page's own, listed at the end of
  [The API](#the-api): a program leaves that to the page, in a browser.

### Checking a wall

`qkvm.conformance` holds a running wall to the promise of [The API](#the-api) as a program
meets it: every promised read, what each answer holds and the kind of each value, the
refusals and their codes, the headers. It reads only. It sends nothing but GET, and so adds,
changes and presses nothing, and opens no live line and no console; it asks each machine it
reads for its history and one picture, as a tile of the page does, and with an operator's
token what its KVM can wake. One machine of each kind is read, or every one with
`--every-machine`; `--no-pictures` asks for no picture.

```
python -P -m qkvm.conformance https://192.168.1.20:8787 --token-file token.txt --cafile cert.pem
```

- **The token** is one for a script ([Scripts and wall screens](#scripts-and-wall-screens)),
  a viewer's or an operator's, alone on the one line of a file of its own. It is sent to that
  wall and nowhere else, and never written out. A token for the machines it may look at is
  enough.
- **The wall's certificate.** One that a public authority vouches for needs nothing more.
  The one qKVM made itself is given with `--cafile` (`tls/cert.pem` in the wall's data folder,
  copied to where the check runs), and the wall is reached by an address the certificate is
  for: one qKVM listens on. There is no way to check without verifying it, since the token
  would go to whoever answers. Over plain HTTP, the check says that the token crossed the
  network unencrypted.
- **Behind a proxy that signs people in** (a wall started with `--sso-header`), check the
  wall's own address: through the proxy, `GET /api/v1/session` signs in whoever the proxy
  names.
- **What it says:** a line for each thing it looked at, `ok`, `FAIL` (what is not as
  promised, by the field and its kind, never its value), `note` or `skip`, and at the end how
  many of each. It exits 0 where the wall answered everything as promised, 1 where it did not,
  and 2 where it could not check: the wall out of reach, its certificate not trusted, the
  token not taken, the wall locked (started with `--locked-start`, and nobody has signed in
  since), or older than 0.2.0.
- **Versions.** It holds the wall to the promise as the copy of qKVM it is run from has it,
  and to no more than the wall's own version promised: a request or a field promised since a
  later version is not asked of it (`skip`), nor a code of its words that every request or
  device may answer with since a later one; a field, a code or a word the wall added
  since is a `note`. `--strict` makes those failures and expects all of it whatever the wall's
  version: for a wall of the very same version, as qKVM's own tests run it against a wall with
  a stand-in of every kind of machine.
- **For a program's own tests** (the Desktop App's joint test with a wall, a phone app's):
  run the check from the version of qKVM the program was written against (`pip install
  qkvm==0.4.0` in an environment of its own is enough; it needs no wall of its own), against a
  wall of every version the program is to work with, set up with machines and a token for a
  script, and stop the release on any exit code but 0. A newer wall has to pass whole; against
  an older one, what is skipped is what the program cannot ask there.

## Metrics

A monitoring system can collect the state of the wall: *Settings > Metrics* makes a token, and
from then on `GET /metrics` answers whoever sends it, in the text format that Prometheus and
everything that reads its format understand:

```
scrape_configs:
  - job_name: qkvm
    metrics_path: /metrics
    authorization:
      credentials: qkvm_...            # the token, as shown once when it was made
    static_configs:
      - targets: ["192.168.1.20:8787"]
```

qKVM answers when it is called by an IP address, by a name without a dot, or by one ending in
`.local`, `.lan`, `.internal`, `.home.arpa` or `.ts.net`. Any other name the collector is to
reach it by has to be listed under `allowed_hosts`, as for a browser; use the
[offline server settings command](#advanced-server-settings).

| Metric | Says |
|---|---|
| `qkvm_devices{state}` | how many tiles are in each state: `online`, `no_signal`, `offline`, `auth`, `error`, `busy`, `connecting` |
| `qkvm_device_up{id,device,kind,group}` | 1 while that device answers, 0 while it does not |
| `qkvm_device_picture{...}` | 1 while it shows a picture; for a server, while it is switched on |
| `qkvm_device_last_seen_seconds{...}` | seconds since it last answered |
| `qkvm_device_temperature_celsius{...,sensor}` | how warm it is: the KVM itself (`sensor="device"`), or each sensor of a server |
| `qkvm_server_healthy{...}` | 1 while a server's management controller calls it healthy |
| `qkvm_unlocked` | 1 while qKVM can talk to its devices (somebody has signed in since it started) |
| `qkvm_sessions`, `qkvm_devices_configured`, `qkvm_update_available`, `qkvm_info{version}`, `qkvm_start_time_seconds` | about qKVM itself |

- The token is shown once and qKVM keeps only its hash. It lets its holder read the above and
  nothing else; a new one replaces it, and *Switch off* makes `/metrics` answer nobody.
- While metrics are on, qKVM goes on watching the devices after the last person has signed
  out, as it does for alerts: the saved device passwords stay usable in memory for that.
- After a restart qKVM goes on by itself. Started with `--locked-start` (see
  [Keeping it running](#keeping-it-running)), nothing can be collected about the devices
  until somebody signs in; `qkvm_unlocked` is 0 until then, which is worth an alert of its own.
- A collector is nobody watching: a JetKVM that is not on screen is only asked whether it
  answers, as for alerts, and its one viewer is left to whoever wants it.
- `GET /healthz` is separate and needs no token. It says that qKVM is running, which version,
  and whether it is still waiting for a sign-in after a restart (`"locked"`).

## History

qKVM keeps what it saw of each machine, beside the settings: `history.sqlite` in the data
folder. The activity log says who did what; this says what happened to the machines. For each
of them, by its id and nothing else: the states its tile went through (a row when the state
changes, not at every look), when it was last heard from, the readings it reports (a KVM's own
temperature; for a server every temperature and fan) at a slow pace (a sample a minute, sooner
when a reading moves by a few degrees), and the power events: every power button pressed from
the wall, at the moment it was pressed (a press that is waited for until it is seen done is not
moved to the end of the wait), and every change of power state the wall noticed, of a machine
that has a power to tell (a server, a PC with Intel AMT, a KVM with its power board; a KVM
without one has none).

- **Enlarged, a tile says so under its picture:** when the machine was last seen, how much of
  this week it was online, and where the machine reports readings, a small graph of the last
  day for each kind of them (temperatures, fans). "Online 99.2 % this week" is of the time the
  wall was watching: a wall that was stopped for two days, or locked after a restart, saw
  nothing in that time, and that time counts neither as online nor as down. Where more than a
  tenth of the week was not watched, the line says so: "of the 2 d 3 h it was watched this week".
- **How it looks.** Every look anybody takes at a machine reaches the history: a browser, the
  alert round, a collector. And once a minute qKVM looks by itself, the way the alerts look
  (a JetKVM that is not on screen is only asked whether it answers), so that a machine is
  watched while qKVM is unlocked whether or not anybody has the wall open.
- **How much is kept:** ninety days, and 200 MB, `history.sqlite` and `history.sqlite-wal`
  together; beyond either, the oldest rows go first, every ten minutes (as much of them as it
  takes at once, within about half a minute and some of it at the least, along one line of
  time for all the machines; what is left over goes at the next round). The `-wal` file holds
  what was written since the file was last brought up to date, and is held to a tenth of the
  size allowed (8 MB at the most): whenever it grows past that, what it holds goes into the
  file, once qKVM's own reads under way have ended. A read asked for meanwhile waits until that
  is done (three seconds at the most, and is then told to try again in a moment): reads that
  kept coming, one beginning before the other ended, kept it from ever being done. The file is
  kept to the rest.
  (So between two rounds the two grow by what ten minutes bring, and while a round gives the
  room back, what it moves passes through the `-wal` file, a share at a time.)
  (A program outside qKVM that keeps a read of the file open, a database browser, a
  monitoring script, Litestream, or that reads it again and again, one read beginning before
  the other ends, keeps the `-wal` file growing until it lets go: qKVM's own reads wait while
  the file is brought up to date, those of another program cannot be made to. qKVM then waits
  for it a second each time it tries (a minute after the last try, or sooner where the `-wal`
  file has doubled, and twice at each round), and its own reads wait that second with it and
  are answered. A round stops trimming as soon as it meets that, which would only grow it
  more; the log says so.) Both limits can be set with
  [offline server settings](#advanced-server-settings): `history_days` (1 to 3650) and `history_mb` (10 to 100000); nothing, or 0, means
  the default. (A server with forty readings writes about 2 MB a day at the default pace; a
  KVM a few hundred kB. One machine puts 128 readings a minute in the history at the most: a
  controller that names its sensors anew at every look, or whose readings jump at every
  look, gets no more than that.)
- **What it holds, and what not.** A row is a device's id, a time, a state, a reading or the
  name of a button: no name, no address, no password, no text that was typed. The history is in
  no export, and an import leaves it alone (see [Export and import](#export-and-import)); a copy
  of the data folder carries it along (the file, and `history.sqlite-wal` beside it: brought
  into the file every ten minutes, whenever it has grown past its share, and when qKVM stops).
  A machine taken off the wall takes its history with it, however busy the history is. `qkvm
  status` says how large it is.
- **It is never in the way.** Rows are written by a thread of their own, from a queue of bounded
  size: nothing that keeps the history makes the wall wait, and where the disk refuses, rows are
  dropped and counted, and the log says so once a minute. A file that cannot be read, at a
  start or later, is moved aside (`history.damaged-<time>.sqlite`, the second it was moved
  aside, for somebody to look at; removed by itself once that is longer ago than the history
  is kept), a fresh one is started, and the log says so: the wall comes up either way. A file
  that is whole is never moved aside for a fault of qKVM's own: the log says that with its
  details, and the file is kept. Three reads of the history at a time are answered, from
  everybody together, and one at a time of each account or token: its next read waits its
  turn (eight seconds at the most), and after a read the same one waits as long again as that
  read took. Whoever asks beyond that is told to come back in a moment (503 `busy`).
- **A script reads it**, with a viewer's token or better, for a machine the account may see:
  `GET /api/v1/devices/{id}/history?what=summary&since=&until=&limit=&every=`, times in
  seconds since 1970. `what=summary` (the default) answers when the machine was first and last
  heard from (`first_seen`, `last_seen`), its last state and power state (`null` where it has
  none), how many seconds of the window it was `watched` and `online`, `share` (online over
  watched; `null` where nothing was seen), and the names of its `sensors`. `what=states`,
  `events` and `samples` answer
  `rows`, oldest first, up to `limit` (1000; 5000 at the most), and `more` says when the page
  was cut: narrow `since` and `until` then. A state row is `{t, state, code}`; an event row
  `{t, kind, what, ok, note}` with `kind` `pressed` (`what`: the action, `ok` whether the device
  took it, `null` where nobody knows, `note` the error code where it did not) or `power`
  (`what`: `on` or `off`); a sample row `{t, sensor, unit, value}`. With `every=900`, samples
  come as `series` instead, one per sensor (`{sensor, unit, points}`), each point
  `[t, average, min, max]` of a span of that many seconds; `limit` then counts the points, and
  a page that is cut loses whole sensors at its end, never the newest spans: a sensor whose
  series does not fit whole is left out (where the first does not fit, the page holds none:
  narrow `since` and `until`, or ask for longer spans). The window is the
  last week, for samples the last day, unless `since` and `until` say otherwise. This request is
  part of `v1`.

## Activity log

Who signed in, changed what, and did what to which machine: *Settings > Activity*, for admins.

- **The record is a set of text files** in the data folder: `audit.log`, and before it
  `audit.log.1` to `audit.log.9`, the oldest last. One entry a line, in JSON: `time` (seconds
  since 1970), `event`, `ip`, `user` (the account, or a token's name with " (token)"), and what
  it concerned: a machine by its name (`device`) and, since 0.2.0, its id (`device_id`). They
  are written first, by a thread of their own; never rewritten; what
  `--audit-syslog` sends on; what grep and tail read when qKVM is down. When the newest is
  full it becomes `audit.log.1`, each of the others one older, and the oldest goes; a step of
  that which fails (a file held open by another program, on Windows) is taken up again at the
  next entry, from where it stopped, and no other file goes. A line cut off by a power cut is
  ended before the next entry, which is not lost with it.
- **What is not in the log is said.** While the disk is slow, entries wait in memory: the page, a
  machine's history and a check say how many are *not written yet*, and a download is refused
  until they are. Those a full disk refused are counted as missing, and a download that cannot
  say so itself yet has `-incomplete` in its name. A stop waits 15 seconds at the most: the log
  of qKVM then says how many entries are lost, and from when to when.
- **How much is kept:** 50 MB, in ten files of 5 MB. A busy wall (64 machines with alerts
  on, three people working at them: live views, keyboards taken, actions, sign-ins, some 1,200
  entries a day) writes about 190 kB a day: 50 MB is some nine months of it. An entry is 90 to
  180 bytes (since 0.4.0 some 136 bytes more, its place in the chain: about five months then);
  a live view is two, keyboard and mouse taken and given back two more. At the worst,
  64 machines whose state changes at every look of the alerts (every half minute) write some
  27 MB a day, and 50 MB is two days of that. The size is `activity_mb`
  (10 to 100000; nothing, or 0, is 50), read at the start. Change it with
  [offline server settings](#advanced-server-settings). A wall whose settings say a
  size already keeps it.
- **The page reads an index of it**, `audit.sqlite` beside the files: the same entries, with
  what they are found by, so that a search of a long log is answered at once (on a test PC, a
  100 MB log of 630,000 entries: a word that is nowhere in 0.2 s, one machine's alerts on a
  day a year ago in 0.2 s, the newest page in a few thousandths; reading the files for the same
  takes 2 to 5 s). It is made from the files and from nothing else, and holds what they hold
  and no more: an entry that goes from the files goes from it. It takes about two and a half
  times the files' size (some 125 MB beside their 50 MB, as it comes). At the first start of
  0.2.0 it is made from the files an earlier version wrote (a few seconds for 20 MB), and
  again whenever it is damaged, missing, of another
  version, or finds that a file no longer holds what it read of it (a power cut can take the
  last lines of a text file, which is not written through to the disk at every entry, and leave
  them in the index) (some 15 s for 100 MB): nothing of the log is lost, and the log of qKVM
  says so.
  Nothing waits for it: the text files are written whatever it does, the wall answers as fast,
  and where it is behind (being made, its disk refusing) the page reads the files themselves,
  slower, with the same answers, for 5 s at the most (a page of a download, 15 s, and 20 s at
  the most with its wait for the index, below): a question that takes longer there is answered
  503 `activity_unavailable`, to be asked again in a moment or narrowed down. Whenever its
  `-wal` file has grown past 16 MB, what that holds goes into the index once qKVM's own reads
  under way have ended, and a read asked for meanwhile waits until that is done (two seconds at
  the most, with its wait for the index to catch up; then 503 `activity_unavailable`, to be
  asked again in a moment), as the history's reads do: reads that kept coming, one beginning
  before the other ended, kept it from ever being done. A program outside qKVM that reads the
  index that way, or keeps a read of it open, still can; qKVM then waits for it a second at
  each try (once a minute), and the log's reads wait that second with it and are answered. A
  download waits so too, its first page two seconds as a read does and each page
  after it up to 15 s, and only then, or where the index is made again meanwhile, goes on from
  the files: after the last entry the index gave it (from the newest where it gave none), each
  entry once (refused with 503 `activity_unavailable` where the files no longer hold the last
  page it was given). It leaves the record its room: where the disk has less free than two text
  files and 32 MB more, it waits (the log of qKVM says so), and the page reads the files.
  Where two of the files begin with the same line (a copy made by hand), it steps aside until
  one of them goes, and is made again then. The newest file's last line counts once it has
  ended, for the index and the reading of the files alike (a line written into the file by
  hand without its end is run into by qKVM's next entry, and is no entry for
  either; one cut off by a power cut is ended at the next start).
- **In the page** the log is searched (under the names the page shows, or the ones in the
  file), narrowed to sign-ins, actions on machines, changes or alerts, to a machine (what was
  done to it; what was written before 0.2.0 named it only, and is found by the name it has
  now), to an account or a token (typed: one that was removed is in the log all the same), and
  to a time from and to; older entries come a page at a time (those of the moment a page ended
  in come on the next one: a removal of many machines can write hundreds with one time; of a
  moment with more than 500, the newest 500 are shown). It is downloaded as a table (CSV)
  or as the lines themselves, all of it or what is shown: made a page at a time, however long
  it is (never the whole log in memory: beyond 8 MB in a temporary file in the data folder,
  gone once it is sent, or at the next start where a power cut left it), and sent once it is
  whole, with its length, so that one cut off on its way shows as cut off; one that cannot be
  made whole is refused (503 `activity_unavailable`). It takes none of the record's room: where
  the disk would keep less than the index waits for, it is refused (507 `not_saved`). Three are
  made or sent at once, one of each account (beyond that, 503 `busy`), and one whose asker went
  away is made no further. What goes from the log while a long one
  is made (the oldest file, when the newest is full) is not in it; made from the files
  themselves, it is of the files as they were when it began (on a share, the newest file is
  then moved on only once it is made: nothing is lost, the file grows past its size meanwhile).
  Enlarged, a tile shows an admin the last three things done to its machine beside its
  history (live views left out: "Nothing but live views" where its last 100 entries are only
  those), and *All of it* opens the log on that machine.
- **What is written:** sign-ins and sign-outs, wrong passwords and codes; a program's sign-in
  through the browser asked for, or asked for with another secret than it was begun with (of each, one a
  minute of an address and ten a minute in all; the next one says with `unsaid` how many were left
  out), refused because too many are under way (`full`, one a minute), let in or turned away; every change of the
  settings, accounts, tokens, machines and saved actions; every action on a machine, and one
  that failed; a two-factor code typed for a KVM, taken or not (`code_taken`, `code_refused`), never the code; a live view opened and ended, with how long it was open; keyboard and mouse
  taken, taken over and given back; a server's console opened, or asked for and not had;
  alerts (one of a [watched screen](#watching-a-screen) with `watch`, `minutes`, `back` where it
  is over, and `picture` and `picture_at` where a picture was kept; one of a KVM that needs a two-factor code with
  `code`, `code_needed`); a file of the wall exported or taken in, and a download of this log with what it was
  of. Never a password, a key pressed, or a text that was typed. An account's live views write
  120 entries an hour at the most, and the next one says how many were left out: two entries a
  view, a script opening lines in a loop would otherwise push out of the log what was done
  before it. The same for a server's console opened, and for one asked for and not had: 120
  entries an hour of each account, each; and an opening of a server that no entry of that
  account named in the last hour is written whatever is left, so that every server whose
  console an account opened is named in the log within the hour (openings beyond that are
  counted).
- **Read in turns,** as the history is: one read at a time of each account (its next waits its
  turn, and after a read as long again as it took), three at once from everybody together;
  beyond that, 503 `busy` with `Retry-After`. A read of the index is given up after 5 s
  (503 `activity_unavailable`: narrow it down). A read that waited asks again whether its asker
  may still have it (signed out, removed, or no longer an admin meanwhile: refused), and so does
  a download before each page.
- **A chain that shows an edit (since 0.4.0).** Each line the wall writes carries, at its end,
  its place in a chain: `"chain": {"n": 1234, "prev": "...", "mac": "..."}`. `n` counts the
  lines from the first the log ever had. `prev` is the head of the chain before the line (64
  hex digits), and `mac` signs the head after it (32 hex digits). The head after line `n` is
  SHA-256 over, one after the other: the text `qkvm activity log link 1` and a line feed, the
  head before it (32 bytes), `n` as 8 bytes (the highest first), and the SHA-256 of the line's
  canonical form. The canonical form is the line's fields but `chain`, as JSON with the names
  in the order of their characters (code points), no blanks, each character beyond ASCII as a
  `\u` escape (two of them beyond `\uffff`), whole numbers in decimal and others in the shortest
  form that reads back the same (`1763300000.123456`, `0.1`, `1e-07`), `true`, `false` and
  `null`: what Python's `json.dumps(fields, sort_keys=True, separators=(",", ":"))` writes. So
  a line hashes the same on every system and Python, in the files and in a download. `mac` is
  the first 16 bytes of HMAC-SHA256 over the text `qkvm activity log mac 1`, a line feed and
  the head, with the log's key. The writer does this as it writes, in its order, one line at
  a time; a line cut off by a power cut is no line of the chain, and the log checks to its last
  whole line. It costs some 136 bytes a line (a typical entry of 164 bytes becomes 300, so the
  same `activity_mb` keeps some 45% fewer lines: about five months of the busy wall above, where
  it was nine) and some 14 microseconds of the writer's time; nobody waits for it.
- **The key** is made at the first start of 0.4.0 and kept in the wall's settings, which are
  sealed with the vault key outside the data folder, never in the activity log and never in
  the clear. The settings also keep where the chain had come to: the line and head of its last
  seal, kept at each (at the start and the stop, every hour, the daily seal). Before its first
  line the wall holds the files to that, and what it finds wrong there it says in a seal of its
  own (`broken`), which every check counts as a problem.
- **What is caught**, of somebody who edits the files or a copy of them and does not hold the
  vault key: a line changed, taken out, moved or put in among chained lines; the log written
  anew with the chain worked out again; the chain taken away from lines (to have them taken in
  as an earlier version's: a later start says so), from all of it (a chain is begun again only
  where the settings know of none), or from seals; lines put in where the wall did not stop;
  the end cut off while the wall ran (its own last head), or while it was stopped (the settings
  say where it had come to); the oldest file taken away without its seal.
- **What is not caught:** somebody who holds the running wall, or the data folder together with
  the vault key (as it comes, the vault key lies in a folder beside the data folder: whoever has
  the whole disk has both). They can write the log anew and sign it, settings and all; only heads
  kept elsewhere show that (below). Nor, without such heads: lines written after the last seal
  the settings kept, cut off after a crash (an hour's at the most; a wall that stops as it should
  keeps its stop seal); settings put back from an older copy together with a log cut back to it;
  and lines put in after a stop seal while the wall was stopped, which look as an earlier
  version's do (`qkvm --roll-back`): they are taken in at the next start, and every check says
  so as lines not proved, never as plainly intact. A log put back from a backup without the
  settings, or deleted, shows as broken: each start writes a seal that says so until the chain
  is past the line the settings keep, and every check names those seals until the log lets
  their file go as it grows (put back the settings and the log together, from one backup, and
  the start finds them as they were).
  The key stays the same for the life of the wall: a wall that goes back to 0.3.2 keeps it in
  its settings, and a password reset does not touch it. A wall whose settings are lost and
  made anew makes a new key, and its earlier lines then check as not signed by it.
- **Seals** are lines of the chain written by the wall itself, `log_sealed` with `why`:
  `genesis`, the first line of the chain, which takes in the lines an earlier version wrote as
  they are (`before`: how many, numbered from the first line of the oldest file; `files`: the
  line and head at the end of each of their files), so that they are checked as "from before
  the chain" and never as broken; `start` and `stop`, as the wall begins and ends to serve
  (`key`: what the key it signs with is known by, never the key); `hourly`, every hour in which
  something was written; `pruned`, written just before the oldest file goes: the last line it
  holds and the head after it (`to`, `head`), or of a file from before the chain how many lines
  it holds (`let_go`), so that what the log lets go of as it grows is not missing; `unchained`,
  lines without the chain that a start finds right after a stop seal (an earlier version ran in
  between, `qkvm --roll-back`), none of them a seal, taken in as they are (`count`) and said as
  not proved; `broken`, what a start found wrong (`said`; `held`: where the settings said the
  chain had come to), always a problem; and `daily`, for the alert destinations below. A run
  whose stop seal is missing (a crash, a power cut, the program killed) is said by a check, and
  is not broken.
- **Heads kept outside the wall.** Every line goes to syslog with its chain
  (`--audit-syslog`): what a collector keeps is the head of every line. And an alert destination
  with *Daily seal of the activity log* ticked (not offered for PagerDuty, where every event
  opens an incident) is sent, ten minutes after each start and then once a day (within a pause
  too; in its quiet hours, when they end), a message that is no trouble: `qKVM activity log seal: line N head H`
  (the first line of the message, where other changes go with it),
  through the alerts' own way out, with no secret in it and nothing of what the log says. With
  those heads kept elsewhere, even a log written anew with the key shows.
- **Check the log** (*Settings > Activity*, beside the downloads) reads the files through on the
  wall (some 3 s for 50 MB), with the key, and against the head the wall wrote last and the place
  its settings keep, in whatever order the lines are. It says
  intact, with the first and last line and the head; or broken at line N, and what: a line not
  as the wall wrote it (its signature does not match: changed, or written by somebody without
  the key), lines missing, a line out of its order or there twice, a line put in without the
  chain, lines from before the chain not as they were when it began, the oldest lines gone with
  no seal saying they were let go, a seal that does not fit, the end cut off while the wall ran
  or while it was stopped, and what a start found wrong. Intact means the lines are as the wall
  wrote them. It cannot show an older copy of the whole data folder put back (the settings and
  the log together, from a backup or a copy of the disk), which checks as the wall wrote it then:
  only heads kept outside the wall show that (below).
  One check at a time for the whole wall; the check itself is then a line of the log
  (`log_checked`: who checked, whether it was intact, the last line and its head). Lines not
  proved are said wherever the check is (`unproved`: how many, in its answer and its line):
  such a log is intact only where it is chained, never plainly.
- **Away from the wall:** `python -m qkvm.checklog FILE`, where `FILE` is the log's own files,
  `audit.log.9` to `audit.log`, the oldest first, or a download as JSON lines (all of it: what a
  search leaves out shows as missing; a table, CSV, cannot be checked). It reads them and
  nothing else. Without a key it checks how the lines hang together; with `--key-file KEY`
  each signature too (`python -m qkvm.checklog --save-key KEY --data-dir DATA` writes the key
  into a new private file: whoever has it can write lines that check, so keep it as the vault
  key is kept), or with `--data-dir DATA` the key is read from the wall's settings (with
  `--vault-key-file` where the vault key is elsewhere), and the log is held to the place the
  settings keep for its chain as well. `--heads FILE` holds the log to heads kept outside: lines
  as syslog keeps them, the daily seal messages, or lines `N HEX`.
  What is given is checked as the whole log: where the settings, or a head kept outside, name a
  line after its last, lines were cut off its end, and it is broken, in whatever order its lines
  are. A download ends where it was made, and the wall writes on: check it with `--part`. Lines
  known to come after it are then said, and it is intact as far as it goes and not proved
  complete (compare with when it was downloaded). Only you say that a file is a part: the order
  of its lines never does. A log cut short shows in a part too once the wall has written after
  it, as the numbers it gives again do not fit the heads kept, or are missing.
  Intact cannot show an older copy of the whole data folder put back (the settings and the log
  together), which checks as the wall wrote it then: only heads kept outside the wall show that.
  `--json` says it as JSON (`part`, and `later`: the last line known to come after a part).
  Exit status 0 intact; 1 broken; 2 could not check (a file that cannot be read, a CSV, a log
  without the chain, a key that is not the log's); 3 intact where it is chained, with lines not
  proved (taken in after the wall stopped, as above); 4 (`--part`) intact as far as it goes, and
  not proved complete: lines are known to come after it. Where more than one holds, the first of
  1, 4, 3 and 0: a part known to go on that holds lines not proved is 4 (what it says, and its
  JSON, say both).
- **The first start of 0.4.0** takes the log in once before its first line (some 3 s for
  50 MB; what is done meanwhile waits in memory and is written right after). A 0.3.2 wall's
  files and index are used as they are; the downloads keep their format, with `chain` added to
  each entry (in the table, under `more`).
- **For a program** (an admin's session; a token is never an admin): `GET /api/v1/audit` with
  `q` (words, any of them, in any case; several `q`), `kind` (`signin`, `action`, `change`,
  `alert`), `device` (a machine's id), `user` (an account's name, or a token's as the log
  writes it, `night script (token)`; in any case),
  `since` and `until` (seconds since 1970), `before` (older than this: the next page),
  `limit` (1 to 500, 100 left out) answers `entries` (newest first, as written), `more`, and
  `missing` (entries that could not be written, or are not yet, or null). `GET /api/v1/audit/export` takes the
  same but `before` and `limit`, and `format` (`csv` or `jsonl`), and answers the file with its
  `Content-Length`, or 503 `activity_unavailable` or `busy`, 507 `not_saved`. `POST
  /api/v1/audit/check` checks the chain and answers `running`, `said` and `result` (`intact`,
  `first`, `last`, `head`, `problems` with `line`, `what` and `said`, `notes`), or 202 with how
  far it got where it takes longer than 20 s, or 409 `no_chain` where the wall writes its log
  without the chain (its key could not be saved at the start: the log of qKVM says why); `GET
  /api/v1/audit/check` answers the same, of the check under way or the last one. Of these, what is
  said of one machine (`GET /api/v1/audit` with `device` and `limit`, which the Desktop App reads) is
  promised in [The API](#the-api), with the picture of a screen alert; the rest is the page's own,
  and changes with it. `qkvm status` says how large the files and the index are.

## JetKVM

Add a JetKVM like any other KVM: type its address and qKVM recognises it. Leave the
password empty if the JetKVM has none; the user name is ignored. A JetKVM has no "send me a
picture" request: its screen exists only as WebRTC video, so qKVM connects the way the
JetKVM's own page does. What that takes (the `aiortc` package and the video decoder it
brings) is installed with qKVM. It is most of what an install takes on disk (75 to 120 MB of
it, depending on the system), and is loaded only once there is a JetKVM on the wall.
How a JetKVM is reached is its owner's choice, made at the device's own page (*Settings*,
*Access*), and qKVM goes along with it:

- **HTTPS or plain HTTP.** Out of its box a JetKVM serves plain HTTP. With its HTTPS mode on
  it serves HTTPS beside that, with a certificate of its own making or one you give it.
  qKVM asks both ways and uses HTTPS wherever the JetKVM offers it, also where `http://` was
  typed in front of the address; its certificate is remembered on first contact, as a
  Comet's is. An address typed with `https://` is never answered the plain way: where only
  plain HTTP answers, that is said, and the address is yours to type with `http://`. A
  JetKVM added over plain HTTP says so in the list of what was added.
- **When that is changed later, the tile follows.** A JetKVM on the wall over plain HTTP is
  asked every ten minutes whether it offers HTTPS by now, and moved there when it does, where
  what answers there is that JetKVM: a certificate no other tile has, and the number it gives
  for itself the tile's (anything else there, a gateway's port that leads to another device
  say, is not followed, and the log says so). It
  is asked as well before qKVM signs in to it, and before a password you type for it is
  sent or a saved one is used in an edit, so that none goes out unencrypted where HTTPS is on
  offer. Each move is in the activity log. The other way round nothing moves by itself: a
  JetKVM that stops answering over HTTPS for two minutes and answers over plain HTTP keeps
  its address, with a password or without, and its tile says so. Over plain HTTP nothing is
  checked any more, and the certificate remembered for it is let go of by a person only: to
  allow it, change its address to `http://` (and type its password again, if it has one).
- **With a password or without.** Type the password when adding it, or leave it empty for
  one that has none. A password switched on at the device later shows on its tile as
  *Login failed*, with **Update login** to type it in. A JetKVM fresh from its box, where
  nobody has chosen yet how it is signed in to, lets nobody in and is said to be that.
- **The JetKVM it was added for, and no other.** qKVM remembers the number a JetKVM gives for
  itself when it is added, and asks it again before every video connection, over which every
  key, text and press goes: another JetKVM that took its address (a new lease) is sent none of
  them, and its tile says so. One without a password says its number to anybody, and is asked
  before anything goes. One with a password says it only to whoever is signed in, so over plain
  HTTP its password goes, unencrypted, before it can be told apart from another JetKVM with the
  same password. That is why HTTPS is the better choice: there the certificate remembered for
  it is checked before the password goes.
- **Loopback-only mode** (*Settings*, *Advanced* on the device) shuts everything but the
  device itself out, qKVM included.
- **Virtual media**, for an admin: an image of its own storage in its drive, as a CD-ROM drive or
  a disk, and images uploaded there through qKVM (see [Virtual media](#virtual-media)).

Three things are different from a Comet, and they come from the device:

- **One viewer at a time.** A JetKVM shows its picture to a single connection. While it is
  on the wall, qKVM is that viewer. When someone opens the JetKVM's own console, the tile
  says *In use elsewhere* and qKVM stays away, so it never throws that person out.
  **Show here** on the tile takes the picture back (and disconnects them).
- **Signing in signs others out.** A JetKVM with a password has one session for everybody:
  when qKVM logs in, a browser logged in to that JetKVM has to log in again, and the
  other way round. qKVM logs in once and keeps its session for as long as it can.
- **It must be reachable directly**, on the LAN or over a VPN such as Tailscale. JetKVM
  Cloud only works from a browser signed in with Google, so qKVM cannot go through it. Its
  picture comes over a connection to the very address qKVM reaches it at: of the network
  addresses a JetKVM offers for its video, qKVM tries only that one (whatever answers at a
  JetKVM's address could otherwise have qKVM send its checks to any host it named). A JetKVM
  reached through a reverse proxy, a forwarded port, an SSH tunnel, a route through NAT or a
  4via6 route offers addresses of its own, none of them the one qKVM reaches it at, and gives
  no picture there: its tile says that no video connection came about.

The picture is decoded on the computer running qKVM, and a JetKVM sends video at the rate
of the screen it watches. Measured with a 1920×1200 screen at 60 frames a second, one JetKVM
takes about 15 % of one core of a desktop processor for as long as qKVM is connected to it:
while somebody has the wall open, and five minutes after the last viewer has gone. Then qKVM
disconnects and it takes nothing. A JetKVM nobody has watched for a minute or more sends its
first picture some five seconds after qKVM connects to it (a real one did every time; after a
long rest it once took longer than fifteen): its tile says *Waiting for the first picture*
meanwhile. Held for those five minutes, the picture is there at once when somebody looks again;
the JetKVM's own page takes the viewer as at any other time, and the JetKVM works harder
meanwhile (a real one: 8 % of its processor, where it used under 1 % with nobody connected).
When its computer's screen comes back on a connection qKVM holds (the computer woke, or its screen
did), the JetKVM says so at once and sends the first picture of it a moment later (a real one:
within a second or two). Until that picture comes, the one from before is not handed out as the
screen: the tile waits for it, and a live view that opens or asks for a picture meanwhile gets
none (one that is open keeps what it shows). That moment is no sign of a JetKVM that stopped
sending video, however old the picture from before: the first picture is waited for twenty
seconds, where a JetKVM that stops sending pictures of a screen it shows is given five. Where none
comes by then, it is taken for one that stopped, as after those five: called offline for the
moment it takes to connect again, and a live view that held its keyboard and mouse takes them
again (a real one once sent no picture on the connection it held while its computer was woken,
and a new connection had it at once). Where qKVM falls behind decoding its video (a busy
computer: eight pictures may wait to be decoded, an eighth of a second of a JetKVM's sixty a
second), or a part of it is lost on the way for good, it goes on from the next key frame, which
it asks the JetKVM for (where decoding is behind, four times a second at the most), and shows the
last picture until then; a JetKVM that sends none when asked has its connection made anew after
five seconds without a picture, and each time in a row after twice as long as the time before,
forty seconds at the most.


Keys, typed text, keep-awake, Wake-on-LAN, the ATX power extension and reboot are in the action
menu. **Text is typed in the keyboard layout the JetKVM says its computer uses** (set on its own
page): for each of the nineteen layouts it offers, with the keys of the layout Windows has under
that name, from tables made of Unicode CLDR's keyboard data (`qkvm/layouts.py`); a character that
takes a dead key is typed as that key and the next (on a German keyboard, an e with a circumflex
is the circumflex key, then e). A character the layout has no key for (a Latin letter on a
Russian keyboard), or any character where the JetKVM names a layout qKVM has no table for, is
refused before anything is typed, with its place in the text and the layout named (not the
character itself: the words are kept in the activity log, where a typed text never goes). A
JetKVM whose layout was never chosen gets US keys, as its own page types them. Caps Lock is not
looked at: where it is on, letters come out the other way round. A layout of another system
(Linux, macOS) may have a few symbols elsewhere. **The live view's keys are not touched by
this:** they are places on the keyboard, and the computer makes of them what its layout has
there, as of a keyboard plugged into it. On a real JetKVM with a Windows PC behind it, keys,
Ctrl+Alt+Del, *Type text* (every character of a US keyboard, 48 a second), the saved actions and
keep-awake were seen to arrive on the PC, and so were the live view's keys, pointer, buttons and
wheel; the restart works. The ATX extension's short press woke a real one's PC from its sleep,
and its power and disk lights were read (see [Limits](#limits)); its long press, reset and
Wake-on-LAN have so far only been tried on a stand-in.

**How keys and the mouse go.** A JetKVM has a binary channel for them (`hidrpc`), which its own
page uses, and so does qKVM: each key, move and click goes at once, without waiting for the one
before, and the JetKVM does the keyboard's in the order they were sent and the mouse's in the
order they were sent. (A key and a mouse report that reach it at the same moment may be done in
either order, as from its own page; a person's Ctrl and click are far enough apart. The wheel,
which that channel has not got, goes over the other one, and may land a moment before or after a
press of a button made at the same time.) A key held in the live view is kept alive as its own
page keeps it: the JetKVM lets go of a key 100 ms after it was pressed or last kept alive. Its
page sends a keep-alive every 50 ms, qKVM every 30 (one that comes early counts in full, so a wall
that is busy for a moment has more time to spare). So when qKVM vanishes (stopped hard, or the network between them cut) a key it held
is let go of within a tenth of a second (a real one: 0.1 s after the last keep-alive, where it
took some six seconds before); Ctrl, Shift, Alt and Win the JetKVM never lets go of that way, and
those wait until it notices that the connection is gone, some seconds later. A keep-alive that
comes more than about a tenth of a second late lets go of the key for good: over a link that
stalls that long, the computer stops repeating a key that is still held. An action types one key
a round trip, each once the JetKVM has said that it has it, so one key is on its way at the most
(on a local network 48 keys a second, where the other way gave 33). A JetKVM that does not answer
qKVM's question on that channel within two seconds of its opening (a firmware older than the
channel) is spoken to as below; keys and actions then wait those two seconds once a connection.
One whose answer comes later (a wall busy for seconds, or a JetKVM still setting the channel up)
is asked again once a second for ten seconds, as its own page asks, and gets its keys and mouse
over that channel from the first moment nothing of qKVM's is down on it or on its way to it, and
no action types.

Over that other way, JSON-RPC, a JetKVM does each request in a task of its own, so two that arrive
together are done in either order. qKVM sends it keys and the mouse one at a time, each once the
JetKVM has answered the one before; sent without waiting, a real one typed the alphabet out of
order and kept a key and a mouse button down. On a local network an answer takes a few
milliseconds. Over a slow link (a VPN, Wi-Fi) keys wait their turn: at a tenth of a second there
and back, some five keys a second go through, and fast typing falls behind. Moves of the mouse and
turns of the wheel that wait add up, so the pointer keeps up (a turn of the wheel may then land a
little before or after where the pointer went meanwhile); a press or a release of a button stays
where it was made. A JetKVM that leaves one of them unanswered for five seconds, or falls far
behind, has its connection ended (it lets go of every key then, and what waited to go is lost)
and made anew; its tile stays online, and whoever held its keyboard and mouse is told at their next
key. On either way, an action that types waits for keys of the live view still on their way, and
is refused (*busy*) where they take longer than that; where the JetKVM does not say that it has a
key the action pressed, the key is let go of and the connection is ended as well.

**Letting go.** A JetKVM lets go of the keyboard when the connection that pressed it ends and when
its own page takes the viewer; never of a mouse button: a real one kept the left button down
across both, for whoever came next. So qKVM lets go of what it has down before it ends a
connection itself (the tile edited or removed, the wall locking itself or stopping, nobody
watching), and a connection after one that ended with something of qKVM's down, or maybe down,
begins with "nothing down" (the keyboard, and the mouse's buttons where the pointer was last put).
To the computer a JetKVM's mouse is two, one put at places and one moved by steps (the live
view's locked pointer), each with buttons of its own: a drag begun with one and ended with the
other is let go of on both. Where the JetKVM closes only the channel keys and the mouse go over, the
buttons and the keyboard are let go of over the other. An action that types stops where its
connection is ending: it lets go of its key at once, nothing of it goes after that, and it says
after how many keys it stopped; a key held in the live view is no longer kept alive then, so the
JetKVM lets go of it within a tenth of a second.
Whoever holds the keyboard and mouse in the live view loses them, and is told so, as soon as
somebody opens the JetKVM's own page, and nothing more goes to it, also not the rest of a text
being typed, but one thing: a letting go. A JetKVM goes on doing what the old connection sends for
about a second after the hand-over, and closes it then; a key pressed in that second stays down
for whoever has taken the viewer (a real one repeated it until the page's own connection ended),
and a letting go sent in that second lets go of it (seen on the real one too). Over `hidrpc`,
where qKVM cannot tell whether its last key was done before the hand-over or after, it sends one
letting go of the keyboard where the last it said had a key down, and of the mouse's buttons where
they were down, at once, behind everything of its own (the JetKVM does them in order), and nothing
else; its keep-alives stop. Over JSON-RPC, a key or a mouse button qKVM pressed that the JetKVM
did after it had handed its viewer over (its answer comes after the JetKVM said so) is let go of
by one more report as that answer comes, and one it never answered is let go of the same way once
no answer has come in time, while the connection is still open, and again, in turn, should its
answer come after all; a mouse button held as the page took over is let go of once no mouse
report of qKVM's is in the JetKVM's hands; qKVM waits up to two seconds for such answers before it
closes its connection, also when the tile is edited or removed or qKVM stops in those seconds.
A power button is not pressed where the page took over meanwhile (the action says so, also where
it was cut off while qKVM still asked whether the power board is on), and one that was on its way
is said to be "may have been done", as it is whichever way qKVM's connection to the JetKVM ended
while the press was on its way (the tile edited or removed, the wall locking itself, the
connection given up or closed). A press the JetKVM does only after qKVM's connection to it has
closed is the one thing nobody lets go of then (see [Limits](#limits)).

## Servers

A server board has a management controller of its own (a BMC): AMI MegaRAC on ASRock Rack,
Gigabyte and many others, iDRAC on Dell, iLO on HPE, OpenBMC. They share one interface,
Redfish, and qKVM speaks it. Add a server like a KVM: type the address of its controller,
with the controller's user name and password, and qKVM recognises it. *Find KVMs on my
network* finds controllers as well.

**A server's tile shows the server's screen**, as a KVM's does, where the controller runs AMI's
MegaRAC firmware (ASRock Rack, Gigabyte and many others). Redfish itself has no picture; the
screen is in the console that the controller's own web page opens, and qKVM takes it from there:

- It signs in to that page with the login saved for the controller and opens the console. The
  tile shows the screen; enlarged, **Control** takes the server's keyboard and mouse, and **Send
  keys**, **Type text** and **Ctrl+Alt+Del** work as they do for a KVM. These go to the server's
  own USB over the same console. A power command never goes that way: the power buttons are
  Redfish's, as below.
- It holds one of the controller's console seats (as a rule there are two) while somebody
  looks at the wall, and gives it back twenty seconds after nobody does.
- It keeps out of the way of whoever works at the console. Somebody who opens the controller's
  own console while the wall has it is let in at once, keys and all, and the wall goes on
  looking. Whatever a live line had down on the server is let go of first, and the line has the
  keyboard no more: it is told so within a second (`in_use`), and a key of its own meanwhile is
  refused the same way. Keys go only once the
  controller has said that the console is the wall's; a console that another session still
  holds is shown, and nothing is typed into it. When somebody has the console first, the controller asks them whether a newcomer
  may look; the wall does not leave that question on their screen. It leaves the moment it is
  told to wait, shows how the server is, says why, and looks again ten minutes later.
- A console is opened only where the controller says that the server's own monitor stays on
  while it is open: both of the two words it hands out with the console's pass
  (`automatic_off`, `local_monitor_off`) are said, and both are a plain no. A controller that
  says anything else (both on, or only one of the two off) or does not say is left alone, and
  the enlarged tile says which of these it is, and that there is no picture for it.
  Ten minutes later it is asked again, in case the setting was changed.
- A controller ends a console session in which no key was pressed for a while (half an hour,
  on the boards this was tried with), and a wall that only looks presses none. It opens the console again at
  once, and the tile keeps its picture for the moment that takes.
- The tile's footer says how large the screen is, how the server is and how warm. Enlarged,
  **Health** shows every temperature and every fan.
- The picture is read in Python, and what a controller sends is not believed. A text console
  costs next to nothing; a screen that changes all over (a video, a desktop being dragged
  about) takes seconds a frame on a desktop processor. The frames of two servers are read at
  a time and the others wait their turn, so busy screens slow each other's pictures and
  nothing else. No frame may be longer, or bring more, than a screen of its size could take
  twice over, and a screen larger than 2048 pixels either way is not shown.

**Where the controller runs OpenBMC** with its KVM (its manager says so: a graphical console of
the KVM-over-IP kind), the screen comes from that console instead: a WebSocket on the controller,
`/kvm/0`, that carries the protocol of VNC, read by the same reader as a [VNC server](#vnc-servers).
qKVM opens it with the Redfish session it holds already, so there is no second sign-in; it takes one
of the controller's four console seats while somebody looks, and gives it back a minute after nobody
does, and before the session it was opened with. The console asks for no password of its own; one
that does is sent nothing, since the only password here is the controller's. Keys, typed text and
keyboard and mouse over the live line go over that same console, as a VNC server's do (key events
by keysym, the pointer at a place in the screen's pixels), and OpenBMC's VNC server (obmc-ikvm)
turns them into the server's USB keyboard and absolute mouse. It makes each key event the key of
a US keyboard it is on and takes Shift only from the Shift key itself, so typed text goes with
Shift pressed around a capital or a sign, and a character the US layout has no key for is refused
(422 `invalid`) before anything is typed. It takes nothing from a viewer for
its first frames, about a second, so keys wait that long after the console opens. OpenBMC's web
server lets whoever may open the console type into it (an account with the right to configure
components or the manager): an account that may not is refused the console, picture and keys
together, and the tile says so. A controller whose VNC server has no USB keyboard to write to (a
build without one) takes the keys and they go nowhere, which nothing on the console tells qKVM.
This was built from the source of OpenBMC's web server and its VNC server and tried against a
stand-in; on OpenBMC's own image in QEMU only the console's sign-in could be tried, since that
image has no console (see [Limits](#limits)).

On a controller of another make (iDRAC, iLO and the rest speak consoles of their own; an iDRAC's
own VNC server, where it is switched on, can be a tile of its own: see [VNC servers](#vnc-servers)), and
whenever the screen cannot be had, the tile shows how the server is doing instead. That, and
what else a server's tile gives:

- Whether it is **on or off**, its **health** as the controller judges it, how warm its
  processors are and how many fans are running. Enlarged, every temperature and every fan,
  and which of them the controller is not happy with.
- **Power on** switches the server on and **Shut down** asks its operating system to shut
  down. A server that is already on, or already off, is left as it is and says so, which
  is what makes them safe to run on a whole selection: after a power cut, *Power on* brings
  back the servers that stayed off and does nothing to the ones that came back by
  themselves. (A KVM's power button cannot promise that: it presses a button, and what the
  press does depends on whether the computer is on.) **Hold power button** cuts the power,
  and **Press reset button** restarts it the hard way. **Restart controller** restarts the
  controller itself; the server keeps running. **Start into BIOS setup** tells the controller
  to boot the server into its firmware setup once (Redfish's `BootSourceOverrideTarget`
  "BiosSetup", for one boot) and then switches it on, or restarts it if it is on, so it comes
  up in its BIOS setup; the question before it names the server and says which. It is offered
  only where the controller says it allows that boot override, is for one server at a time
  (its large view opens to show the setup screen), not a bulk run, and is written in the log.
  A boot override another tool set (a network boot, or one for every boot) is not replaced,
  nor is a server touched that is switching on or shutting down just then: the button says so
  and does nothing (and where the override was set already before the press, that it still is).
  Once the override may be set, the button says whether it is: where the
  controller refuses the restart for certain, or its answer to the override itself is lost, the
  override is set back to off, so no ordinary boot lands in the setup (where it showed off already
  when it was set back, before a change of the press's that may still be made, that is said as a
  maybe); where the restart may
  have gone through (its answer lost, an error of the controller's own, or an answer a command
  does not have), or a server switched on is not seen to come on, it is left set and the
  button says so. The clearing reads first and leaves an override another tool has set by
  then (one set in the moment between that read and the clearing is not seen); an override
  that was set already before the press is left as it was, and said. A controller that takes
  the override, or its clearing, for later (202) is read until it shows it; where it shows
  that it did not keep the override, nothing is restarted (where it cannot be read, the
  restart goes out). Where it is read back, the power that read shows decides what goes out: a
  server switched on meanwhile (at its button, by another tool) is restarted, and one that began
  to change its state is left alone and the override cleared again. After a 204, which is what
  the board this was tried on answers, the change is not read back, and the power is read once
  before the power command, for five seconds at the most (a connection to ask on, waited for or
  made, included), and decides as above. That board
  answers no read for about a minute after the change: where that read gets no answer, the power
  read before the change decides, and a server read off then and switched on by somebody during
  the change is sent *On*, which a server that is on takes as nothing to do, so the button says
  done, nothing restarts, and the override waits for that server's next boot. A server switched
  on into its setup is waited for that minute and the usual 25 seconds
  after it before the button says it did not come on. A restart that the controller accepts is
  not seen done (the server is on
  before and after): the override stays set until the server boots, and the large view shows
  whether it did. A press that has not come to its restart within two minutes goes no further
  (where the restart would go on a new connection, with the time that connection may take to
  spare): nothing is restarted, and the override is cleared again. Nothing under way is cut off
  for that: a request is waited out within its own time, and a clearing goes to its end, so the
  answer can take several minutes on a controller that is slow at every step (some ten, and
  more where it has to be signed in to again or a read is asked again on the way). The page
  waits four, then says it had no answer and that the setup boot may be set; the activity log
  has how it ended.
- **Locator light on** lights the server up, front and back, for whoever is standing in
  front of the rack looking for it. The tile says so for as long as the light is on.
- **Virtual media**, for an admin: an ISO image of the folder named in *Settings > Server images*
  in the server's virtual CD-ROM drive, which its controller reads from qKVM while it is
  mounted, and the server started from it once or until it is unmounted (see
  [Virtual media](#virtual-media)).
- **Open console** leads to the controller's own page, where its remote console is. Where
  the controller hands out a pass for that (AMI's does, on the boards whose maker left it
  in), the link leads straight into the console, signed in. See below for what that means.
- [Alerts](#alerts) tell you when a server is switched off or comes back, when its
  controller stops answering, and when the controller reports a critical fault, with the
  names of the sensors behind it. A fault that comes and goes (a fan at its limit makes a
  controller call itself critical and well again every few seconds) is one problem: the tile
  stays on it, and "recovered" is said once it has stayed away for five minutes.

A few things are worth knowing:

- **Done means seen.** A controller answers "accepted" before anything has happened, and now
  and then nothing does. When a server is switched on, or its power cut, qKVM waits until it
  sees the server on, or off, and says so if it does not get to. A request to shut down is
  different: the system takes the time it takes, and the tile shows when it is off. Where no
  look at the server comes back in that time, the button says that it may have been done
  (`timeout`), not that it was not; so does a command the controller answers with an error of
  its own (a 5xx): only a refusal (a 4xx) says that nothing was done. A bulk run's *Retry
  failed* does not press those again.
- **A controller has its moments.** It is a small computer, and one in perfect health lets a
  request time out now and then, or answers errors for some seconds while its server starts
  or stops. The tile does not change for that. It does once the controller has given no
  proper answer for three quarters of a minute.
- **One sign-in, kept.** A controller allows only a few sessions at a time. qKVM signs in
  once, goes on using that session, and gives it back when the server is taken off the wall.
- **The server it was added for, and no other.** A controller's maker may put one certificate,
  and its key, on every board, and a rack often has one password: after a new lease another
  server's controller may answer at a tile's address, and its certificate does not tell it apart.
  So qKVM remembers two numbers when a server is added, and keeps them in an export file: the one
  its computer gives for itself (its UUID), and the one its controller's Redfish service gives in
  its service root, which anybody may read. Before the password goes to the controller (when
  qKVM signs in, and again when that session has run out) the service root is read and its
  number compared. Before every power button, the locator light, *Start into BIOS setup*, the
  console's own sign-in (the screen and the keys come through that console; asked again once that
  sign-in is done, before the console is opened) and *Open console*, the computer is read and its
  number compared, and the command goes only under the session that read came under: another
  server does not know that session, so what takes a command is the server that was asked. Every
  look compares too, so the tile never shows another server's power, name and sensors as this
  one's. Where another server answers, or one whose computer names no number where this one's
  did, nothing is sent to it (not the password where its controller's number differs; no command,
  no key, no console), and the tile says so from the moment that is seen until this server
  answers there again. If it is the server this tile is for now (another board, or its controller
  set back to its factory settings, which may give its service another number), edit the tile and
  type its password; saved without being checked (*Save anyway*, password or not), the tile keeps
  the server it was added for. A tile with no number kept (one kept beside its twin) takes the
  first it sees, as a certificate is
  remembered on first contact. A board whose computer gives no number (all zeros) is known by its
  controller's alone; one that gives neither is not told apart this way.
- **A rejected password is left alone.** Controllers lock an account after a few failed
  logins, for you as well. A password that the device said no to is tried again after a
  minute, five minutes after that, a quarter of an hour after that, and from then on once
  an hour, however often the wall is looked at or signed in to meanwhile. A KVM and a
  JetKVM are treated the same, and the controller's own console is offered the password
  no sooner than that. Only a no counts. A sign-in that is answered with an error of the
  device's own, or not at all, says nothing about the password: it is tried again after
  ten seconds, then after twice as long each time, five minutes at the most. A JetKVM
  that says when to come back (it shuts an address out after five wrong passwords) is
  asked then, and no sooner than a minute. The console's web page has waits of its own
  after such a failure: half a minute, then one, two and five, and ten where asking
  again would change nothing. (A device that answers everything but its sign-in is shown
  as having a problem, not as offline.) Typing the password again tries at once: with
  *Update login* on a tile that says *Login failed*, in the device's own dialog
  otherwise. What was rejected is kept in memory: after a restart of qKVM it is tried
  once more. While it waits qKVM still asks twice a minute whether the device is there,
  without the password, so a machine that goes off meanwhile is shown as offline.
- **The account decides what works.** An account with the controller's read-only role is
  enough to show the state. The power buttons and the locator light need the operator or
  administrator role.
- **A console opened from the wall is signed in as that account.** The pass works once and
  goes to the browser of whoever clicked, nowhere else; that they went in is written to the
  activity log. Operators and admins of the wall can do this, viewers cannot, and an account
  limited to some machines only for those. If the people on your wall should not have what
  the controller's account has, give the wall a controller account that has less.

## Intel AMT

A business PC with Intel vPro Enterprise has a management engine beside its processor
(Intel AMT) that answers while the PC is off, asleep or hung. qKVM speaks WS-Management to
it, as Intel's own tools do, and reads its screen through the engine's own KVM. It was built
from Intel's published class reference and MeshCommander's
published source (read to learn the redirection handshake, not copied), tried against a
stand-in, and tried on one real machine, a business PC with a recent Intel AMT, set up by hand
in admin control mode without user consent (see [Limits](#limits) for what exactly), and since on
five more business PCs, two walls at once, whose lessons are below (an engine that refuses a wall
for a while, a shutdown that takes its time, one viewer at a time on the KVM). Add a PC like
a KVM: type its address, with the engine's user name (`admin`, as it comes) and password, and
qKVM recognises it. *Find KVMs on my network* finds such PCs as well.

What a PC's tile gives:

- Whether it is **on, off, sleeping or hibernating**, as the engine reports it. A PC that is
  off is there, and dark, as a server that is off is; one asleep is shown as on.
- **What the PC is:** make, model and serial number, processor and memory, the BIOS version,
  the AMT firmware version, and the name the engine has for it (the tile's name, unless you
  give it one). The tile says *PC with Intel AMT* where a server's says *Server*.
- **Its screen**, through the engine's KVM, where the PC was set up in admin control mode with
  user consent off, and its KVM is switched on: on the tile, enlarged, and on the
  [live line](#live-view-and-control), where **Control** sends its keys and the pointer. *Send
  keys*, *Type text* and the saved actions that press keys work as for a KVM. Where its screen
  cannot be had, the tile says why, in plain words: the KVM is switched off (on the engine, or
  in the MEBx), the PC is vPro Essentials (no KVM), or a session needs the code the PC shows on
  its own screen (client control mode always asks for one; admin control mode does where
  consent is on), which a wall cannot type. No session is opened then, not even to find out:
  the code would appear on the PC's screen for nothing.
- **Whether its KVM could be used**, and the **control mode** the PC was set up in, client or
  admin, as the tile's enlarged view says.
- **The power buttons.** *Power on*, and *Shut down*, which asks the operating system (that
  needs Intel's management service in the operating system; where the engine does not offer
  an orderly shutdown, the button says so and does not pull the plug instead); *Hold power
  button* cuts the power; *Press reset button* resets a PC that is on (one that is off is
  sent nothing, and the button says so, as for a guest of Proxmox). *Start into BIOS setup*
  arms the PC's firmware setup for its next boot (once) and then switches it on, or resets it
  if it is on, so it comes up straight in its BIOS setup; its large view opens so the setup
  screen shows from the start, and a session is opened before the press when that view is open
  (see below). A PC that is already on,
  or already off, is left as it is and says so, as a server is. Done means seen: after switching on or
  cutting the power, qKVM waits to see the PC in its new state, and says so if it does not.
  On the real machine: switched on, it was seen on after 2 to 13 seconds (its engine answers
  slowly while the PC starts); its power cut, the screen went dark at once and the engine said
  "off" after 12 to 15 seconds. A shutdown is done once the engine has taken it: Windows then
  says "You're about to be signed out" for a minute and shuts down, and the tile says *Off*
  about 80 seconds after the click; until then it says *Shutting down* (the engine itself says
  nothing of it), and *Shut down* pressed again meanwhile says it is shutting down already. The
  engine offers no power cut while the operating system shuts down: *Hold power button* then
  says that a shutdown is under way and sends nothing, and sends the cut where the engine offers
  it. Where the PC is not off three minutes after, the tile says so: Windows may be installing
  updates, or the operating system did not take the request (it needs Intel's management
  service), and *Hold power button* is the way then. It says *Shutting down* for a quarter of
  an hour at the most (somebody at the PC may have cancelled it). A reset is done once the engine has taken it too: the PC's
  power does not change, so there is nothing to see it by.
- **No power cut while a KVM session is open.** The engine neither offers cutting the power
  (nor a power cycle) while somebody has its KVM or its serial console open, nor does it when
  asked, and lists it again about a second after the session ended. qKVM closes its own session
  for *Hold power button*, waits up to five seconds for the engine to offer the cut again, and
  opens no session until the PC is seen off; another viewer's session (Intel's own tools, say)
  it cannot close, and the button says why nothing was done. A PC that went off meanwhile is
  sent nothing. A command whose answer did not come back, or came back as something that cannot
  be read (no `ReturnValue`, or no SOAP at all), is said to have perhaps been done, as for every
  device: look at the PC before pressing again. Only a SOAP fault, a refusing `ReturnValue` or an
  answer of the 4xx kind says that it was not done.
- **The PC it was added for, and no other.** Over plain HTTP, or with its certificate not
  checked, nothing else tells one engine from another, and PCs set up alike often have one
  password and one Digest realm: after a new lease another PC may answer at a tile's address.
  qKVM remembers the number the PC gives for itself (its PlatformGUID) when it is added, and
  keeps it in an export file. Before every power command and before switching its KVM it asks
  for the number again, and sends the command, and reads what the command is decided by (its
  power, its KVM's settings), only under the nonce that answer came under: an engine takes
  only nonces it handed out, so what takes the command is the PC that was asked. Where the
  engine hands out another nonce meanwhile, or says no, it is asked again (three times at the
  most, then the button says that nothing was done). No look runs in between. Before each
  session to its screen it asks again as well. A look reads the number every ten minutes, and
  at once where the engine answers in another realm. Where another PC answers, or one that
  names no number, nothing is done to it (no power command, no key, no session to its screen),
  and the tile says so from the moment that is seen (a look, a button, the screen) until this
  PC answers there again. If it is the PC this tile is for now (its board was changed, say),
  edit the tile and type its password. A tile with no number yet (added while its PC could not
  be reached, or from a file without it) takes the first one it sees, as a certificate is
  remembered on first contact. An account that may not read the hardware asset information
  gets no number, nor does an engine that has no such thing to say; such a PC is not told apart
  this way, and works as before. Where the number could not be read as the PC is added, or as
  its tile is edited with the password typed (a fault of the engine's own, an answer qKVM makes
  nothing of), that is said and nothing is saved: the next try takes it. That an engine takes
  only its own nonces is how Digest is meant to
  work, and was tried on a real engine (see [Limits](#limits)).
- **Start into BIOS setup.** *Start into BIOS setup* arms the firmware setup for the next boot,
  once (Intel's `AMT_BootSettingData` with `BIOSSetup`, made the next boot by
  `CIM_BootService.SetBootConfigRole` as a single use, with every other boot option set to its
  own safe value so nothing another tool left pending is carried out), then switches the PC on
  where it is off, or resets it where it is on, so it comes up in its BIOS setup. The question
  before it names the PC and says whether it will be switched on or reset. Where a boot option
  that destroys data (a secure erase) is already armed, qKVM does nothing (it neither clears it
  nor carries it out) and says so. The setup boot is single use: it clears at the next boot
  whether or not qKVM boots it; and where it could not be armed in full, or the power change
  is refused for certain (a refusal, or a SOAP fault), qKVM clears it again, so no ordinary boot
  lands in the setup (it reads first, and does not write over a boot option that destroys data
  which another tool armed by then: that is said instead; where it reads not armed, nothing is
  cleared, and that is said; a setup boot armed already before the press is left as it was, and
  said, also where nothing was armed). Where the power change's answer is lost or cannot be read,
  or a PC switched on is not seen to come on, the boot is left armed and the button says so;
  a reset the engine takes is not seen done, and the boot stays armed until the PC boots. A
  PC that is changing its power state just then is left alone. A press that has not come to its
  power change within two minutes (as over Redfish) sends nothing more and clears what it armed;
  nothing under way is cut off for that. An operator or an admin may press it;
  it is written in the activity log; it is for one machine at a time, not a bulk run (it opens
  the machine's large view to show the setup screen). A PC whose engine says it cannot do it
  (`AMT_BootCapabilities`) is not offered the button.
- **Consent is read at most every five minutes.** How the KVM is set up (its control mode,
  whether user consent is on, whether it is switched on) is read afresh at most every five
  minutes. The engine enforces consent itself, so where consent was switched on since the last
  look, at most a few short sessions are begun (which the engine refuses, or shows its code for)
  until the next look re-reads it and no more are.

**The screen, as the engine gives it.** The KVM is reached on the engine's redirection port
(16995 with TLS beside 16993, 16994 beside 16992), with the same account and password, a Digest
sign-in of Intel's own, and the certificate qKVM remembered on 16993 (the engine shows the same
one on both). Then the engine speaks RFB, as a VNC server does. qKVM knows the redirection port
only beside the engine's own ports: an engine reached at another port (forwarded by a gateway)
has its state and its power buttons on the tile, and the tile says that its screen needs the
engine's ports forwarded as they are. What a real engine was seen to do, and what qKVM does
about it:

- **Three views, a setting of the tile.** Each PC's tile is in one of three, which an admin or
  an operator changes under *Actions* (the tile and its large view say which it is in, and the
  activity log notes each change, `amt_view_changed`):
  - *Health only*: qKVM never opens a KVM session to the PC, so Intel's border never comes up on
    its monitor. The tile shows how the PC is (on or off, what it is) and its power buttons; a
    still, the live view, keys and *Type text* are refused with words that say how to change
    the view. A session open when the view is changed to it is let go of at once.
  - *Stills* (a new tile, and one saved before the views): as described in the next point.
  - *Live KVM*: a session is held while the tile is shown on the wall as well (at the wall's
    pace), so the tile is current and Intel's border stays on the PC's monitor; it is let go of
    a minute after the tile is no longer shown.

  The view is kept with the tile, in an export, and through an edit. It concerns the KVM only:
  the power buttons, *Start into BIOS setup* and switching the KVM on or off are the same in all three.
- **A still now and then for a tile that is only shown; a held session only for the large or
  live view** (the view *Stills*). A tile that is only shown on the wall gets a still picture every five minutes,
  each one a short session: qKVM opens the KVM, takes one frame, and closes it, so Intel's
  border is on the PC's own monitor only for the few seconds that takes. Between stills the tile
  shows the cached picture and says how old it is. Only while the machine is enlarged, or its
  live view is open, does qKVM hold a session open and ask it for what changed at a viewer's
  pace. A still is also taken at once when the tile first appears and after a power change is
  seen. **One viewer at a time:** while another viewer (another qKVM, Intel's or MeshCentral's
  tools) has the KVM, the engine refuses a session (newer engines reset the connection, older
  ones say so), and the tile says *In use by another viewer*, as a JetKVM's does, until a
  session of its own gets in. qKVM asks the port again after fifteen seconds, then thirty, then
  once a minute: each try is a connection to the small computer that is serving the other
  viewer's screen. Meanwhile each look asks the engine, on its other port, whether its KVM is
  still in use, and once it says it is not, the next try goes after the first fifteen seconds.
  A still that gives up waiting for its session (a slow engine: some forty seconds) closes the
  session it began, or, where its sign-in is on its way just then, closes it the moment it is
  open: it is not left open, and held, for a picture nobody takes.
- **The PC's own monitor shows a red and yellow border** around the whole screen while a
  session is open: Intel AMT draws it there, and it is not in the picture the engine sends.
  So the border is on the PC only while somebody watches it close up (the large or live view),
  and for the few seconds each still takes, not for a tile that merely sits on the wall.
- **The first picture takes seconds.** The engine takes only 16-bit colour, sent as raw pixels
  at about 1.5 MB/s: a whole screen of 2560 by 1440 came in about five seconds; after it, only
  what changes is sent, which is quick. (Offered the packed encoding it has, the engine packed
  one rectangle in thirteen and the whole screen came no sooner, so qKVM does not ask for it.)
- **The engine ends a session at its own time** (its `SessionTimeout`, three minutes on that
  machine, whatever was asked meanwhile). qKVM opens the next one at once, and the tile keeps
  its last picture for the seconds that takes.
- **Keys sent in the first moments of a session are dropped by the engine**, so qKVM waits half
  a second after the handshake before it sends any.
- **While the PC starts, its engine is too busy for a new session**: on the real machine none
  was opened in time until 27 to 37 seconds after switching on, about when Windows began to
  load, and the tile says that the PC is starting. A session that is open when the PC is
  switched on, or reset, goes on through the start and shows it: the BIOS's "Waiting Up to 8
  Minutes For KVM FW" (it waits a few seconds for the KVM when a session is open), the maker's
  logo, Windows loading. The engine opens a session for a PC that is off as well (a black screen
  of 800 by 600); qKVM opens none for a tile that is only shown then.
- **Showing the start.** Because a session opened after *Power on* (or *Start into BIOS setup*)
  mostly does not get through until Windows loads, while one open before the press shows the
  whole start, qKVM opens a session before switching the PC on when the machine's large view or
  its live view is open (where its screen may otherwise be had; the page says so with the
  press, as it asks nothing of a PC that is off), and the press waits for that session: the
  setup or boot shows from the first moment. For a tile that is only shown, the press does not
  wait on a session, and Intel's border is not drawn on the PC for a start nobody is watching.
  A session held for the large or live view is let go of a minute after the view closes.

**The serial console (Serial over LAN)** is not on the wall. qKVM has a reader for it: the
same port and sign-in as the KVM, read only (nothing is ever sent to the PC), what the PC writes
kept in a bounded buffer, a ping every two seconds that the engine answers, and the console ended
as the engine expects. On the real machine it opened, stayed open and was ended as it should be,
and the PC wrote nothing there worth showing: nothing while Windows ran or started (Windows writes
to it only where its Emergency Management Services are switched on), and, started into its BIOS
setup with Serial over LAN asked for, a graphical BIOS sent the codes that clear a terminal and
nothing else. So nothing in this version shows it: no PC that writes text there was at hand.
While a serial console is open, the engine does not cut the power either.

**Setting a PC up for qKVM, in short.** qKVM uses an engine that is set up; it does not set
one up (activate, or provision, it). That is done at the PC, or with Intel's tools or
MeshCentral's, never from the wall.

1. **At the PC, in the MEBx** (Ctrl+P as it starts, or the Intel AMT page of the BIOS setup on
   some makes): set the MEBx password (the engine's `admin` account, which qKVM signs in with),
   switch Intel AMT on, and its network access (*Activate Network Access*), with the network
   settings (DHCP, or a fixed address) and a host name.
2. **For its screen on the wall:** *KVM* on (it is, as it comes), and *User Consent* set to
   *None*. That needs admin control mode, which setting it up in the MEBx gives (as do a USB
   setup file and remote configuration with a certificate). A PC set up from inside its
   operating system (host-based setup, as Intel's and MeshCentral's agents do by default) is in
   client control mode: every KVM session then shows a six-digit code on the PC's own screen,
   which qKVM cannot type, so its tile shows power and state, says why there is no screen, and
   what to do (set it up again in admin control mode with consent off, or use a tool that asks
   for the code while somebody at the PC reads it out). A PC with vPro Essentials has no KVM at
   all, and its tile says so.
3. **TLS.** Newer engines take only TLS from the network (16993, and 16995 for the screen).
   An engine's own certificate is remembered on first contact, as a KVM's is; one from your
   company's authority (remote configuration gives one) is checked against the authorities this
   computer trusts, where that authority is among them, and nothing is remembered. qKVM speaks
   to the plain port (16992) only where nothing listens on 16993, and the tile says so.
4. **In qKVM:** add the PC by its address with `admin` and the MEBx password. Where its KVM is
   switched off on the engine (a PC set up by hand comes so), an admin switches it on from its
   enlarged tile.

What the owner of such a PC sets up, and what qKVM does with it:

- **Intel AMT is switched on in the MEBx** (Ctrl+P at boot, or the BIOS setup): a password
  for it, network access, and the engine's host name. There are two ways of setting a PC up,
  and the engine remembers which: **client control mode** comes from a tool run inside the
  operating system (host-based setup) and makes user consent mandatory for every KVM session;
  **admin control mode** comes from the MEBx, a USB setup file or remote configuration with a
  certificate, and lets consent be switched off. Power and state need no consent either way.
  **For its screen on a wall, set the PC up in the MEBx** (that is admin control mode) and
  switch *User Consent* to *None* there. A wall cannot type the code a session asks for, and
  in client control mode every session after two minutes without one asks for a new code.
- **Its KVM switched on.** In the MEBx, *KVM* is on as it comes; on the engine itself a PC
  set up by hand comes with its KVM and its redirection listener off. An admin can switch both
  on from the tile (enlarged: *Switch on its KVM*), which says first what that changes (the
  listener serves the engine's serial console and remote storage as well), and the KVM off again
  under *Actions*, which leaves the listener as it is; both are written in the activity log. It is a setting of the PC's,
  kept by its engine, and qKVM never changes it by itself. Intel's own tools switch it as well.
  Where the MEBx has it off, only somebody at the PC can switch it on.
- **Two ports.** The engine listens on 16993 with TLS and on 16992 plain. qKVM asks both and
  takes TLS wherever the engine offers it; its certificate (the engine's own) is remembered on
  first contact, as a KVM's is. Intel has deprecated the plain port and refuses it from the
  network on newer platforms (from the CSME 16.1 firmware of 2022 on; CSME 19 is TLS only).
  Where nothing listens on 16993 and the plain port answers, the PC is added that way and the
  list of what was added says so, as does the tile. Where something on 16993 takes the
  connection and does not answer as an engine (no answer in time, or a TLS handshake that
  fails: an old engine, or one busy while its PC starts), nothing is added and qKVM says so;
  an address typed with `https://` is never answered the plain way. Type the port yourself to
  settle it (`http://192.168.1.60:16992`). *Find KVMs on my network* goes by the same rule: it
  lists a PC at its plain address only where nothing listens on 16993, at its TLS address where
  something there is slow or fails the handshake, and not at all where something else answers
  there. Added with the kind `amt` through the API and no port, the engine is at its own port
  (16993, or 16992 for `http://`), not at 443 or 80.
- **The sign-in is HTTP Digest**, as the engine wants it, on both ports: the password itself
  never travels, a hash made with a nonce from the engine does, and it is only ever sent to
  the address the password was saved for, after the engine has asked for it. Over the plain
  port a weak password can still be guessed from what travels by whoever listens on the
  network, which is one more reason for 16993.
- **An engine that refuses this wall for a while.** Intel AMT refuses sign-ins from one address
  for a while after failed ones, on both ports and whatever the password, and every try
  meanwhile keeps it refusing: on real engines only a quarter of an hour without a try from
  that address lifted it, while a wall at another address was let in with the same password.
  So a plain no to a password the engine took before is answered once more, with the engine's
  fresh challenge (one engine answered a right password so while another client was using it).
  Refused again, the tile says that the engine refuses sign-ins from qKVM for now, not that the
  password is wrong, and qKVM sends nothing for 16 minutes (its buttons say so and send nothing
  either). A refusal after that wait is tried once more 90 seconds later (a real engine still
  refused after the quiet, and let qKVM in 75 seconds later), and only a refusal then is taken for
  a wrong password (*Login rejected*). A
  password the engine refuses then (or one it never took) is left alone as every device's is (see
  [Servers](#servers)): a minute, five, a quarter of an hour, then hourly. One computer is one
  address: two walls on it, or a wall and Intel's or MeshCentral's tools, with a wrong password
  in one of them keep the engine refusing the other as well.
- **The account decides what works.** The engine's `admin` account can do everything here. An
  account of your own needs the realms for remote control (the power buttons), the hardware
  asset information and the general settings (the name), and for the screen the redirection
  realm (an account other than `admin` was not tried); whatever it may not read is shown as
  not said.

## VNC servers

Any machine that runs a VNC server can be on the wall: a virtual machine whose hypervisor shows
its screen that way (QEMU, libvirt and Unraid, by the port they give each guest: see
[Proxmox and virtual machines](#proxmox-and-virtual-machines); a guest of Proxmox has a kind of its
own), a desktop with TigerVNC, TightVNC, RealVNC or x11vnc on it, a management controller whose own
VNC server is switched on. Choose *VNC servers* in *Add KVMs*, type the address with its port after a
colon where it is not 5900 (`192.168.1.20:5901`), and the VNC password; or type
`vnc://192.168.1.20:5901` with *KVMs and servers* chosen, which says the same. The tile is named
after the name the server gives itself. *Find KVMs on my network* lists what greets as a VNC
server on ports 5900 and 5901.

What works, and how:

- **The picture.** qKVM speaks RFB (RFC 6143), the protocol of VNC, in Python: versions 3.3, 3.7
  and 3.8; the Raw, CopyRect, Hextile, ZRLE and Tight encodings, JPEG within Tight included
  (OpenBMC's console sends that); a screen that changes its size. It asks for one pixel format of
  its own choosing and never leaves that to the server. It stays connected for as long as the
  machine is on the wall, as a viewer that shares the server with whoever else is connected, and
  asks for what changed every quarter of a second while somebody looks at the wall, every ten
  seconds while nobody does. A server that pushes frames at its own pace (obmc-ikvm does) is read
  all the same, and what it pushes while nobody looks is let go of without being decoded. The
  screen is kept as three bytes a pixel: a 1920 by 1080 screen takes 6 MB, and a screen wider or
  taller than 8192 pixels, or of more than 16 million pixels in all, is not shown.
- **Keys and text** from the action menu go as X11 keysyms, which is what the protocol has: the
  server's own keyboard layout turns them into keys. A key combination is pressed in order and let
  go of in the other. Typed text is sent character by character, each as the keysym of that
  character (Latin-1 characters as themselves, others as Unicode keysyms); what the machine makes
  of a character its layout has not got is the server's business. Ctrl+Alt+Del is a chord like any
  other.
- **Live, with keyboard and mouse.** Enlarged, its screen comes over the [live line](#live-view-and-control)
  on the tile's own connection (one connection to the server, whatever the number of viewers),
  asked for what changed 25 times a second while somebody watches, and what a server's pictures
  cost to draw is shared out as below. *Control* takes its keyboard and mouse, one person at a
  time, as for every machine: a key goes as RFB's key event with the keysym of that key (Shift
  and the rest go as keys of their own, and the server's layout decides what they make), the
  pointer as a place in the screen's pixels with the buttons held, a notch of the wheel as a press
  and a release of its button; the back and forward buttons have none in RFB. Whatever was down
  is let go of whenever the line loses them (given back, taken over by an admin, the line closed
  or dropped, fifteen minutes without input, the wall stopping). A server whose password stands
  rejected has no live line; its tile says why. A server set to view only (a view-only password,
  x11vnc's `-viewonly`) takes the events and does nothing with them, which qKVM cannot see: the
  picture shows it. Over plain `vnc://` the keys go in the clear, as the password's answer does
  (below).
- **The password** goes the way VNC authentication has it: the server's challenge encrypted with
  DES under a key made of the password's first eight characters (the rest is not looked at, by any
  server). That is weak, as RFC 6143 itself says: anybody who can read the line can take the
  challenge and the answer away and try passwords against them at leisure, and the pictures and
  keys that follow are in the clear. Keep VNC servers on a network you trust or behind a tunnel,
  and give the wall a VNC password that is used for nothing else. Over plain `vnc://` the answer
  to the challenge goes to whatever answers at that address, since the protocol gives the wall no
  way to tell the server from an impostor. Where a server speaks TLS from the first byte (some
  management controllers do), type `vncs://`: the certificate is remembered on first contact, as
  for every device, and nothing is sent to what shows another. VeNCrypt, which puts TLS inside the protocol, is not spoken;
  a server that offers only that, or another way of signing in that qKVM does not speak, is
  said to on its tile. A server that asks for no password (security type None) is added with the
  password left empty.
- **A rejected password is left alone**, on the same ladder as a KVM's (a minute, five, fifteen,
  then an hour), and while it waits the server is still asked whether it is there, by its greeting
  alone (inside TLS at a `vncs://` address). VNC servers shut an address out after a few wrong
  passwords, for you as well.
- **A VNC server has no number of its own**: it is known by its address and by the name it gives
  itself, and a machine added under two addresses is two tiles.
- **What a VNC server cannot do from here:** there is no power button, no reboot, no Wake-on-LAN
  list, no keep-awake; the action menu offers them until it knows better, and each answers that a
  VNC server cannot do that. There is no *Open console* either, since a VNC server has no page of
  its own; a console link typed into the tile (the hypervisor's page, say) is used as it is.
- **What a server sends is not believed.** Every length is checked against the screen the server
  announced before room is taken for it; a rectangle outside the screen, a stream that inflates
  past what its rectangle can hold, a message of a kind qKVM does not read, floods and stalls end
  the connection with a named reason on the tile, and the server is left alone for a while: one
  that sent what qKVM does not take for fifteen seconds, then twice as long each time it does so
  again, four minutes at the most, until a connection to it goes well. One that lets qKVM in and
  hangs up, at once or after a frame, is connected to as one that is down is: a second later, then
  twice as long each time, a quarter of a minute at the most. A connection that drew a frame and
  is found there five seconds after it began (on a still screen, at its next answer, within a
  minute) is the server there again. One that ends every connection after a time of its own
  (TigerVNC's MaxConnectionTime, a proxy's limit) is connected to again at once the first time;
  each end after that, before a connection has served four minutes, waits longer (15 seconds, a
  minute, then five), and its tile says that it ends every connection, not that it is offline,
  also while nobody looks. Somebody who watches it enlarged, and keys sent to it, have it
  connected at once all the same. (A server that stops answering is one that is down, as
  above.) What a server's pictures cost to draw is shared out,
  since a few kilobytes can cost seconds of drawing: every server's pictures are drawn in the
  same two threads, a few milliseconds at a time, and reading what the servers send is counted
  with it, one server's in half of the program's time at the most and every server's together in
  three quarters (each may take a second's worth at once). JPEGs are decoded in their server's own
  worker and drawn in a thread of that server's own, as many at a time as a tenth of a second
  takes, and its share counts what the worker worked. A server whose
  pictures cost much to draw is shown more slowly, and the others, and the rest of qKVM, go on:
  their pictures wait a few milliseconds at a time behind its own, some tens where a stream of a
  large screen is inflated in one go. One whose pictures take a second or more to decode or draw,
  more than three times in a minute, is treated as one that sent what qKVM does not take (above).
  What every server's updates hold at once, beyond their screens, is held to 512 MB, and any one
  server's to a quarter of it (a rectangle that needs more alone, and one server at a time): an
  update that does not fit waits for others to be drawn, and one that fits does not wait behind it
  unless it has waited ten seconds.

VNC support was typed from RFC 6143 and from TightVNC's description of its encoding, and tried
against a stand-in server written for the purpose, which speaks every version, both ways of
signing in and every encoding above, and misbehaves in the ways tested. A test against real
servers (TigerVNC's `Xvnc` with a terminal in it, and QEMU's built-in server) is written for the
automated tests on GitHub, where the two are installed for that job alone: it types into the
terminal and reads back what arrived, asks the X server where the pointer went, and compares
QEMU's screen with the screenshot QEMU takes of itself. It passed on Linux (Debian, and Ubuntu
24.04) and in the automated tests on GitHub. A libvirt guest's console was shown as a tile. RealVNC,
TightVNC, x11vnc and a controller's own VNC server have not been tried: see [Limits](#limits).

An iDRAC's own VNC server (iDRAC Enterprise, port 5901 where it is switched on in the iDRAC, with the
VNC password set there) is a VNC server like any other: type `vncs://` where its SSL encryption is
on. That was built from Dell's documentation and has not been tried: whether that encryption is TLS
from the first byte, as `vncs://` speaks it, has not been seen.

### No KVM in front of it? A VNC server

A KVM shows a machine's screen from the moment it is switched on: its firmware setup, its boot
menu, a system that does not start. Where none of that is needed, and the machine only has to be
seen and used while its operating system runs (a desktop in an office, a test machine, a virtual
machine whose hypervisor gives it no console qKVM reads), a VNC server on the machine itself is
enough, and costs nothing. What it cannot do: it is a program of the operating system, so it is
not there before the system has started, nor once it has hung or shut down, and it has no power
button. A machine that has to be switched on, or seen while it starts, wants a KVM, its own
controller or Intel AMT.

Running one safely:

- **On your own network only.** Have the server listen on the machine's address in the LAN, or
  in a tailnet (Tailscale) or a VPN, and not on every address it has; and have the machine's
  firewall let its port (5900, or 5901) in from the wall's address, or from that network, alone.
  Never forward the port to the internet, nor open it there: VNC servers on the internet are
  found by scanners, and their passwords tried.
- **A password of its own.** Set a VNC password that is used for nothing else (VNC
  authentication reads its first eight characters only: see above), and give that one to the
  wall. A view-only password, or the server's view-only mode, takes keys and does nothing with
  them: leave it off where the wall is to type.
- **Encryption where the server offers it.** Plain VNC sends the pictures and the keys in the
  clear, and its password's answer can be tried against at leisure. A server that speaks TLS
  from the first byte is added with `vncs://`, and its certificate is remembered. Where a server
  encrypts only in a way qKVM does not speak (VeNCrypt, or a maker's own), carry the line in a
  tailnet or an SSH tunnel instead, with the server listening only where that ends (on the
  machine itself, for an SSH tunnel to it).
- **Say so to whoever sits there.** Where people work at the machine, use the server's setting
  that shows them, or asks them, when somebody connects, where it has one and that suits the
  place.
- **Keep it up to date**, as any program that listens on the network.

On Windows, TigerVNC, TightVNC or RealVNC run as a service; on Linux, x11vnc shows the desktop
that is on the screen and TigerVNC's server a desktop of its own. Of these, only TigerVNC's
server has been tried with qKVM (above). Then add it as the start of this chapter says: qKVM
already shows VNC servers, on a tile, enlarged and live with keyboard and mouse.

## Proxmox and virtual machines

A virtual machine on Proxmox VE is a tile of its own: its screen, whether it runs, and its power
buttons, all through Proxmox's own API with an API token. Nothing is installed in the guest or on
the Proxmox host.

**The token.** In Proxmox (*Datacenter > Permissions*):

1. A user for the wall, `wall@pve` say (realm *Proxmox VE authentication server*; it needs no
   password of its own).
2. A role with `VM.Audit` (to see the guests and whether they run), `VM.Console` (their screens and
   keys) and `VM.PowerMgmt` (the power buttons; leave it out for a wall that only looks). For
   virtual media (at the end of this chapter) as well: `VM.Config.CDROM` (an image in a guest's
   CD-ROM drive, and a drive added where it has none) and `VM.Config.Disk` (its boot order) on the
   pool, and `Datastore.Audit` on each storage that holds the ISO images (`/storage/<name>`);
   leave them out for a wall that mounts nothing.
3. A pool with the guests the wall is to show, and the role given on the pool (*Permissions > Add*,
   path `/pool/<name>`).
4. An API token for the user (*API Tokens > Add*). With *Privilege Separation* on, as it comes, the
   token has only what is given to the token itself: give it the role on the pool as well. Its
   secret is shown once.

Then choose *Virtual machines on Proxmox VE* in *Add KVMs*, type the host's address (`192.168.1.5`,
its port after a colon where it is not 8006), the token's ID (`wall@pve!wall`) where the user name
goes and its secret as the password. The virtual machines the token may see are listed with their
number, name, node and whether they run; tick the ones to put on the wall. To add one at once, put
its number after the address (`192.168.1.5/100`), or paste the address Proxmox's own page shows for
it. The tile is named after the guest. Containers are not listed (see below).

What a guest's tile gives:

- **Whether it runs**, is paused or is stopped, asked of Proxmox every five seconds (a question
  Proxmox writes down nowhere). A stopped guest is there, and dark, as a server that is off is.
- **Its screen**, while it runs: on the tile, enlarged, and on the [live line](#live-view-and-control),
  where **Control** sends its keys and the pointer. *Send keys*, *Type text* and the saved actions
  that press keys work as for a KVM; typed text goes as each character's keysym, as to a
  [VNC server](#vnc-servers), and the guest's own keyboard layout decides.
- **The power buttons**: *Power on* (Proxmox's start), *Shut down* (its shutdown: the guest is asked,
  through ACPI or its agent), *Hold power button* (its stop: the plug pulled), *Press reset button*
  (its reset). What is so already is left as it is and says so, as for a server, and switching on
  and stopping are waited for until they are seen: while Proxmox's task for the command runs, or
  its high availability carries the command out, up to a minute, and then the button says that it
  is still under way (it may yet be done), not that it failed; a task that ends in an error is said
  at once, in Proxmox's words. A guest with nothing in it that hears a request to shut down goes on
  running; the tile shows it, and *Hold power button* stops it.
- **Open console** leads to the guest's console on Proxmox's own page (signed in there, as yourself).
- **Virtual media**, for an admin: an ISO image on Proxmox in its CD-ROM drive, and the guest
  started from it (see the end of this chapter). The tile says what is in the drive
  (`CD: debian-13.iso`).

**The screen, and what it costs Proxmox.** Proxmox has no picture of a guest to hand out. The screen
is in the console Proxmox's own page opens: qKVM asks for a ticket (`vncproxy`), opens the WebSocket
that ticket is for (`vncwebsocket`) and reads the protocol of VNC over it, with the password that
came with the ticket. What was measured on Proxmox VE 9.2, and what qKVM does about it:

- **Every console opened is a task in the node's task log**, which its owner reads. So qKVM holds
  one console per guest while somebody looks at its tile, and lets go of it five minutes after
  nobody does; it opens another only where one ended. A stopped guest is asked for none. A console
  that fails is asked for again after 15 seconds, then after a minute, 5, 15 and 30 minutes. **What
  a tile costs in tasks:** none while nobody looks at it; one each time somebody begins to look
  after five minutes or more without; a tile on a screen that shows the wall all day, one a day,
  and one more each time the guest is started or qKVM restarted. A console held for four hours was
  not ended by Proxmox.
- **Each console held costs the host** two processes and about 120 MB of its memory, and little
  processor time: twenty guests' consoles held at once, each looked at once a second, took 2.4 GB
  of the host's memory and under a third of one of its cores (Alpine Linux at its login prompt, a
  blinking cursor). Holding a console instead of opening one for every picture is what keeps the
  task log readable; letting go of it five minutes after the last look is what keeps that memory free
  for the guests while nobody looks.
- The **first picture** comes about a second after a tile is first looked at. Nineteen asked for at
  once came within 7.2 seconds, half of them within 6.2: Proxmox starts each console's processes as
  it is asked.
- **On the wall's side** a guest whose tile is looked at costs what a server's screen does: about
  5 % of one core of the computer qKVM runs on, most of it making a JPEG of its screen once a second.
- The ticket is used at once, and once: Proxmox waits ten seconds for its one connection, and gives
  no answer at all to a second use, so qKVM gives up on an upgrade that is not answered within eight
  seconds. The password that comes with it expires half a minute after the connection. Neither is
  written down or logged, and neither is kept beyond the connection it opened.
- **A console that fails** (a guest that gives a picture and ends, a console that lets qKVM in and
  answers nothing, a moment of Proxmox's own such as an answer of HTTP 500) is not opened again at
  every picture, key or move of the pointer: a live viewer waits out the same pause as the tile, and
  after three failures in a row the live line ends and the tile says why there is no screen. A
  console Proxmox will not open (403), or that turns qKVM away, is left alone as a refusal, and a
  live line ends at once. A console that served for a while and ended (Proxmox ended it) is opened
  again at once; the next one that ends before it has served four minutes is one more failure, on
  the same ladder (a proxy in front that cuts every connection after a minute costs a console every
  half hour, not every minute). A console that serves a while and then hangs, or sends what qKVM
  does not take, climbs the same ladder, and so does one that lets qKVM in and sends that at once. A
  console that ended because Proxmox started the guest again (its uptime began again just after) is
  no failure, once a minute at most, and an hour after the last failure what failed before is
  forgotten. A guest a Proxmox reports stopped, and then running, by turns has a console opened for
  it at most once every five minutes beside its own ladder, where a guest truly stopped and started
  again has one opened at once: a Proxmox that lies about it that way costs its own task log a
  console every five minutes, no more. A still screen is
  asked for one dot every 25 seconds, so that a proxy in front of Proxmox does not take its quiet
  console for a dead one. How it was paced outlives the wall locking itself and being opened again;
  saving the tile again, or typing its token again, starts afresh.
- The token goes in the `Authorization` header of every request and of the console's upgrade, to
  the Proxmox it was saved for and nowhere else; never into an address, never into the log. Where
  Proxmox, or a proxy before it, says it back in an error, it is cut out of those words before they
  go to the log or the tile; said back in another spelling (split, without its dashes, encoded), none
  of those words are kept, and the tile says that Proxmox's words held the token.

A few things are worth knowing:

- **The token decides what works.** Without `VM.Console` there is no screen, and the tile says so in
  Proxmox's words; without `VM.PowerMgmt` the power buttons answer what Proxmox says. A token without
  `Pool.Audit` cannot list pools, and need not: the guests it may see are listed all the same.
- **A wrong token is left alone**, as every password is (a minute, five, a quarter of an hour, then
  hourly), and for every guest of that Proxmox together. Proxmox holds back each answer to a wrong one
  for three seconds. A right one is signed in once for them all: at a start, every guest goes on at
  that one answer.
- **A guest moved to another node** of its cluster is followed, without anything to do, once the
  virtual machine with its number there is found to be the guest itself (below).
- **Its certificate** is remembered on first contact, as for every device: the node's own. Every
  guest of one Proxmox shows the same, so a guest is known by the number it gives for itself (its
  SMBIOS UUID, which a clone is given anew): one guest added under two addresses of its Proxmox is
  noticed, two guests are two.
- **The guest it was added for, and no other.** Proxmox gives a new virtual machine the lowest
  number that is free, so a guest that is deleted, and another made after it (on its node or on
  another), leaves its number to the new one. qKVM remembers the SMBIOS UUID the guest gives when
  it is added, and keeps it in an export file. It asks for it again before every power button,
  before each console it opens (the screen, and the keys and text that go through it), and before
  it follows the guest to another node; a look asks once a minute, and at once where it finds the
  guest stopped where it ran, running where it was stopped, or started again. Where another
  virtual machine has the number, or one that gives no UUID, nothing is done to it (no power
  button, no key, no console), and the tile says so from the moment that is seen until the guest
  has its number again. If it is the guest the tile is for now, edit the tile and type its token's
  secret. A tile
  with no UUID yet (taken from a file without one, or saved while its Proxmox could not be reached)
  takes the first one it sees, as a certificate is remembered on first contact. A guest whose
  settings carry no SMBIOS UUID (Proxmox gives every new one a UUID; it can be taken out by hand)
  is not told apart this way, and works as before.
- **The tile and the live line share one console**, and so does somebody at Proxmox's own console
  page: the wall shares the guest's VNC server, and pushes nobody out of it.
- **Containers** (LXC) are not shown: their console is a terminal of Proxmox's own. The list says
  how many it left out.

**Virtual media.** *Actions > Media...* (an admin's, in person: it is root on that guest) lists
the ISO images on the storages of the guest's node that the token may see, says what is in its
CD-ROM drive and who put it there from qKVM, and mounts or unmounts one. Every mount and unmount asks first, naming the
guest and the image; the request carries both, and nothing is done where the guest is called
otherwise by then, or the image is no longer listed. Each is in the activity log with the account,
the guest and the image, and so is every start from one.

- **Nothing moves.** The image stays on its Proxmox storage; the guest's settings name it
  (`ide2: local:iso/debian-13.iso,media=cdrom`), always read-only. qKVM never asks Proxmox to
  fetch an image from an address (`download-url`, which also lets one probe the host's network)
  and uploads nothing: put images on a storage on Proxmox itself. Only an image the listing
  shows at that moment is handed to Proxmox, by the name Proxmox gave it; one whose name has
  characters Proxmox leaves out of an uploaded image's is not listed.
- **The drive.** The guest's CD-ROM drive is used (the one with something in it, else the first).
  A guest without one gets one, on the first free of `ide2`, `ide0`, `ide1`, `ide3`, `sata0` to
  `sata5`; a running guest has it from its next start by Proxmox, and the box says so.
- **Starting from it.** *Leave its boot order as it is*: the image is only put in (drivers for an
  installed system, say). *Start from it until it is unmounted*: the CD-ROM drive goes first in
  its boot order, from its next start by Proxmox, or now with *Restart it now*; unmounting it
  puts the order back as it was. *Start from it once, now*: the CD-ROM drive goes first, the
  guest is restarted, and once it runs the order is put back as it was, for every start by
  Proxmox after this one. Proxmox has no start "once" of its own, and a running guest keeps the
  order its process began with: **a restart from inside the guest starts from the image again
  while the image is in the drive**; unmount it when the guest is done with it. A restart from
  here stops the guest at once (as *Hold power button*: unsaved work is lost) and starts it
  again, as two power buttons, with their waits; a reset would not do, as Proxmox takes a new
  boot order only at a start. A boot order written the old way (`boot: cdn`, or none at all) is
  not changed: set one on Proxmox (*Options > Boot Order*) first.
- **The guest it was added for, and no other.** Every request of its media reads the guest's
  settings first and asks the SMBIOS UUID in them, as a power button does; every change is made
  on those settings by their digest, so that Proxmox refuses it where they were changed meanwhile
  (another virtual machine made under the number among them), and the box says so: nothing was
  changed.
- **What the token lacks** is said in Proxmox's words: without `Datastore.Audit` on a storage
  its images are not listed (a storage the token may not see is not even named); without
  `VM.Config.CDROM` nothing is mounted; without `VM.Config.Disk` the image is mounted and the
  boot order left as it is, and the box says so; without `VM.PowerMgmt` it is not restarted.
- **What qKVM remembers** of it (who mounted what, the boot order it replaced) is kept while it
  runs. After a restart of qKVM the tile still says what is in the drive, without who put it
  there, and an unmount leaves a boot order it set as it is, and says so: with nothing in the
  CD-ROM drive, the guest's firmware passes over it to the next.

**libvirt, QEMU and Unraid guests** are plain VNC servers: add them as [VNC servers](#vnc-servers).
Their port and password are in the guest's definition: for libvirt, `virsh vncdisplay <guest>` says
the display (`:0` is port 5900, `:1` is 5901), and the `<graphics type='vnc' ...>` line of
`virsh dumpxml <guest>` has its `port`, where it listens (`listen`, 127.0.0.1 as it comes: let it
listen where the wall can reach it, or tunnel) and its password (`passwd`, which `virsh dumpxml
--security-info` shows). Give the guest a fixed `port` (`autoport='no'`): one given out in turn may
be another guest's after a restart. Unraid's virtual machines are libvirt guests: the *XML view* of
a VM's settings has the same line, and its *VNC Password* is that `passwd`.

**XCP-ng** (and Citrix Hypervisor) is not on the wall: its consoles speak VNC's protocol behind an
HTTP request of their own, with a session; that door is not built.

## Over Tailscale or NetBird

A tailnet (Tailscale's, or a NetBird network) lets the wall reach KVMs wherever they are, and lets people reach the
wall, with no port open to the internet. qKVM talks to each device directly over it, as on a local network; nothing goes
through anyone's cloud but the tailnet's own coordination. qKVM never logs, shows back or exports a key or a token of a
tailnet.

### Finding KVMs on a tailnet

*Find KVMs on my network* asks the machines of the tailnet as well as this computer's own network:

- **Tailscale:** the machines Tailscale says are online, by its command (`tailscale status --json`) where it is
  installed, and where it is not (qKVM in a container beside Tailscale's) by Tailscale's local API, over its socket on
  this computer (`/var/run/tailscale/tailscaled.sock`): never over a network, and only a socket that is one and is
  root's or qKVM's own account's. On Windows the local API (a named pipe) is never asked; the command is.
- **NetBird:** the machines its client lists (`netbird status --json`) where it is installed; where it is not (qKVM in
  a container beside NetBird's), the connected machines its management API lists, once an admin has given that API's
  address and a token under *Settings > Network > NetBird* (see [qKVM in Docker beside NetBird](#qkvm-in-docker-beside-netbird)).

Only addresses of the shared space both give out (100.64.0.0/10) are asked, 256 machines at the most, and what is found
is a suggestion: nothing is added to the wall but what you tick. Where a tailnet is there and could not be asked (its
local API said no, the token was not taken), the search says why under its result, and is made without it.

### Only the wall reaches the KVMs

A tailnet lets every machine in it reach every other until its access rules say otherwise. Give the KVMs and the wall
tags of their own, and let only the wall reach the KVMs:

- **A GL.iNet Comet** has a Tailscale client of its own: switch it on in the Comet's own web page and sign it in with an
  auth key tagged `tag:kvm`. Any other KVM or server's controller is reached through a machine of the tailnet that routes
  to its network (a subnet router), or is added by its address on the network where the wall is.
- **The wall** is tagged `tag:qkvm` (the auth key of the Compose file below, or `tailscale up --advertise-tags=tag:qkvm`).
- **Tailscale's access rules** (the admin console, *Access controls*), in place of the default rule that lets everybody
  reach everything:

```
{
  "tagOwners": {
    "tag:kvm":  ["autogroup:admin"],
    "tag:qkvm": ["autogroup:admin"]
  },
  "acls": [
    // The wall reaches the KVMs, on every port their video and control use; nobody else does.
    {"action": "accept", "src": ["tag:qkvm"], "dst": ["tag:kvm:*"]},
    // People reach the wall, and nothing else of it.
    {"action": "accept", "src": ["autogroup:member"], "dst": ["tag:qkvm:8787"]}
  ]
}
```

- **NetBird** does the same with groups and policies in its dashboard: a group for the KVMs and one for the wall, a
  policy from the wall's group to the KVMs' group, one from your team's group to the wall on TCP port 8787, and the
  policy "Default" (everybody to everybody) taken away.

On the wall's side, `--allow-from` answers only the addresses it names (and this computer) and turns everybody else away
before there is a sign-in page to guess at: `--allow-from 100.64.0.0/10` for the tailnet only (see
[How it is protected](#how-it-is-protected)). On a plain install, `--bind tailscale` listens on the tailnet's address
and on this computer, and nowhere else.

### Names on the tailnet

Tailscale's MagicDNS names every machine: the wall is `qkvm` to the tailnet, or in full `qkvm.<your tailnet>.ts.net`.
qKVM answers every name under ts.net as its own without more settings (a name of a public domain has to be in
`allowed_hosts`). A KVM can be added by its MagicDNS name where this computer resolves those names (a plain install
with MagicDNS on); in a container, add it by its tailnet address (100.x.y.z). Either way its certificate is remembered
the first time, as for any KVM.

### A certificate browsers trust: `--tls-tailscale`

Started with `--tls-tailscale`, qKVM serves HTTPS, and to whoever opens it at its tailnet name
(`https://qkvm.<your tailnet>.ts.net:8787/`) it shows Tailscale's certificate for that name, which browsers trust: no
warning to click through. Every other name and address is shown the wall's own certificate (or `--tls-cert`'s), as
before.

- Switch on *HTTPS Certificates* in Tailscale's admin console (*DNS*). The machine's name and the tailnet's are then
  written into the public logs of certificates (Certificate Transparency), as Tailscale says as you switch it on.
- qKVM asks Tailscale on this computer for the name and the certificate (its command, or its local API in a container),
  checks that it is one key and its certificate, for that name, in its time, keeps a copy in the data folder
  (`tls/tailscale.pem`, its own account's alone) and serves it. It asks again every six hours (Tailscale renews it some
  thirty days before it ends), every hour in its last two weeks, and soon after a failure; a new one is served from the
  next connection on, without a restart.
- The start says which it serves (`https://qkvm.<your tailnet>.ts.net:8787/ with Tailscale's certificate for that name,
  until ...`, or why there is none yet, and that the wall's own is served meanwhile), and so does *Settings > Network*.
- Where qKVM does not run as root, Tailscale on Linux hands the certificate only to an account named in tailscaled's
  environment: `TS_PERMIT_CERT_UID=qkvm` (the account's name or number; for a service, `sudo systemctl edit tailscaled`
  and `Environment=TS_PERMIT_CERT_UID=qkvm` under `[Service]`). The Compose file below sets it for the image's account,
  10001. On Windows and macOS the account signed in to Tailscale may ask.

**Never Funnel.** Tailscale's Funnel puts a service of a machine on the internet, for anybody, under the same name and
certificate. The wall holds the passwords of KVMs and can press the power buttons of servers: it is for your tailnet,
not the internet. qKVM never switches Funnel on, nor anything else of Tailscale's; do not put it behind Funnel yourself.

### qKVM in Docker beside Tailscale

[`docker-compose.tailscale.yml`](https://github.com/qkvm/qkvm/blob/main/docker-compose.tailscale.yml) runs Tailscale's
container and qKVM's in its network, with the socket of Tailscale's local API mounted into qKVM's read-only:

1. Make an auth key in Tailscale's admin console (*Settings > Keys*), tagged `tag:qkvm`.
2. Put it in a file called `.env` beside the Compose file: `TS_AUTHKEY=tskey-auth-...`. It is needed for the first start
   only; take it out afterwards (the machine's identity is kept in the volume `tailscale-state`).
3. `docker compose -f docker-compose.tailscale.yml up -d`, and open `https://qkvm.<your tailnet>.ts.net:8787/` with the
   setup code from `docker compose -f docker-compose.tailscale.yml logs qkvm`.

```yaml
# qKVM beside Tailscale, in containers:   docker compose -f docker-compose.tailscale.yml up -d
#
# Tailscale's own container joins your tailnet as the machine "qkvm", and qKVM's container shares its network: the wall
# is reached at https://qkvm.<your tailnet>.ts.net:8787/ with Tailscale's certificate for that name (--tls-tailscale,
# once HTTPS certificates are on in the tailnet), reaches the KVMs over the tailnet, and "Find KVMs" lists the tailnet's
# machines, read from Tailscale's local API over its socket, which is mounted into qKVM's container read-only.
# Nothing is published on this machine's own network: only the tailnet reaches the wall. Never use Funnel for it.
#
# The auth key: make one in Tailscale's admin console (Settings > Keys), tagged (tag:qkvm, see the guide's chapter
# "Over Tailscale or NetBird" for the access rules), and put it in a file called .env beside this one:
#     TS_AUTHKEY=tskey-auth-...
# It is not written in here, and is needed for the first start only: the machine's identity is kept in the volume
# tailscale-state, and the key can be taken out of .env then. Without one, `docker compose logs tailscale` shows an
# address to sign the machine in at instead.
#
# First run: choose a password at the address above, with the setup code from `docker compose -f
# docker-compose.tailscale.yml logs qkvm`.
services:
  tailscale:
    # Tailscale v1.104.7, pinned by the digest of its image for every platform (the guide says how to move it on).
    image: tailscale/tailscale:v1.104.7@sha256:72c1e19e0aedca96b8533bbb0b4368564410ff20b17e53b804eb6c1f04a31be4
    container_name: qkvm-tailscale
    hostname: qkvm
    restart: unless-stopped
    environment:
      TS_AUTHKEY: ${TS_AUTHKEY:-}
      TS_HOSTNAME: qkvm
      TS_STATE_DIR: /var/lib/tailscale
      # Where qKVM looks for Tailscale's local API (the place tailscaled keeps it on Linux).
      TS_SOCKET: /var/run/tailscale/tailscaled.sock
      # The tailnet as a network of this container's own (not a proxy): qKVM reaches the KVMs through it.
      TS_USERSPACE: "false"
      # qKVM runs as uid 10001: it may ask for this machine's certificate, and for nothing else that changes anything.
      TS_PERMIT_CERT_UID: "10001"
    volumes:
      - tailscale-state:/var/lib/tailscale
      - tailscale-socket:/var/run/tailscale
    devices:
      - /dev/net/tun:/dev/net/tun
    cap_add:
      - NET_ADMIN
      - NET_RAW
    # To reach the wall from this machine's own network as well (it is the tailnet only without this):
    # ports:
    #   - "8787:8787"

  qkvm:
    image: qkvm/qkvm
    container_name: qkvm
    restart: unless-stopped
    network_mode: service:tailscale
    depends_on:
      - tailscale
    volumes:
      - qkvm-data:/data
      - qkvm-keys:/keys
      - tailscale-socket:/var/run/tailscale:ro
    command: ["--https", "--setup-code", "--tls-tailscale"]
    #
    # /keys holds the independent server storage key. Back up this volume separately
    # from /data. Losing it prevents recovery; account recovery codes cannot replace it.
    # Run with as little as it needs.
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    logging:
      driver: json-file
      options:
        max-size: "5m"
        max-file: "3"

volumes:
  qkvm-data:
  qkvm-keys:
  tailscale-state:
  tailscale-socket:
```

### qKVM in Docker beside NetBird

[`docker-compose.netbird.yml`](https://github.com/qkvm/qkvm/blob/main/docker-compose.netbird.yml) runs NetBird's
container and qKVM's in its network. NetBird's own client speaks to its container only, so qKVM asks NetBird's
management API for the network's machines instead:

1. Make a setup key in NetBird's dashboard (*Setup Keys*) and put it in a file called `.env` beside the Compose file:
   `NB_SETUP_KEY=...`, and `NB_MANAGEMENT_URL=...` where you run NetBird's management yourself.
2. `docker compose -f docker-compose.netbird.yml up -d`, and open the wall at its NetBird address with the setup code
   from `docker compose -f docker-compose.netbird.yml logs qkvm`.
3. In NetBird's dashboard (*Team > Service Users*), make a service user that may see the peers, and a token for it. In
   qKVM, *Settings > Network > NetBird > Set up*: the management API's address (`https://api.netbird.io` for NetBird's
   own) and the token. qKVM asks the API once before it saves them, and says how many connected machines it lists.

The token is kept encrypted in qKVM's vault and never shown again; it is sent to the address it was entered for and to
no other (another address asks for it again), over HTTPS only, by the same outbound rules as alerts (a management API
on your own network takes its switch *May be a private address*). It is in no export, and resetting the accounts
(`--reset-password`) forgets it. The activity log says when the settings changed (`netbird_changed`), never the token.

```yaml
# qKVM beside NetBird, in containers:   docker compose -f docker-compose.netbird.yml up -d
#
# NetBird's own container joins your NetBird network as the machine "qkvm", and qKVM's container shares its network:
# the wall is reached at its NetBird address (https://<its 100.x address>:8787/), and reaches the KVMs over NetBird.
# Nothing is published on this machine's own network: only the NetBird network reaches the wall.
#
# The setup key: make one in NetBird's dashboard (Setup Keys), and put it in a file called .env beside this one:
#     NB_SETUP_KEY=...
# Where you run NetBird's management yourself, its address as well:
#     NB_MANAGEMENT_URL=https://netbird.example.org
# Neither is written in here. The key is needed for the first start only: the machine's identity is kept in the
# volumes netbird-config and netbird-state, and the key can be taken out of .env then.
#
# "Find KVMs" lists the NetBird network's machines once qKVM is given NetBird's management API and a token of a service
# user, under Settings > Network: the token is kept encrypted in qKVM's vault and never shown again (see the guide's
# chapter "Over Tailscale or NetBird").
#
# First run: choose a password at the address above, with the setup code from `docker compose -f
# docker-compose.netbird.yml logs qkvm`.
services:
  netbird:
    # NetBird 0.83.1, pinned by the digest of its image for every platform (the guide says how to move it on).
    image: netbirdio/netbird:0.83.1@sha256:3c9d68ae8b730aaed841ff5374e3efad8be550099871a52b1a653d30e5f4faf2
    container_name: qkvm-netbird
    hostname: qkvm
    restart: unless-stopped
    environment:
      NB_SETUP_KEY: ${NB_SETUP_KEY:-}
      NB_MANAGEMENT_URL: ${NB_MANAGEMENT_URL:-https://api.netbird.io}
    volumes:
      - netbird-config:/etc/netbird
      - netbird-state:/var/lib/netbird
    cap_add:
      - NET_ADMIN
      - SYS_ADMIN
      - SYS_RESOURCE
    # To reach the wall from this machine's own network as well (it is the NetBird network only without this):
    # ports:
    #   - "8787:8787"

  qkvm:
    image: qkvm/qkvm
    container_name: qkvm
    restart: unless-stopped
    network_mode: service:netbird
    depends_on:
      - netbird
    volumes:
      - qkvm-data:/data
      - qkvm-keys:/keys
    command: ["--https", "--setup-code"]
    #
    # /keys holds the independent server storage key. Back up this volume separately
    # from /data. Losing it prevents recovery; account recovery codes cannot replace it.
    # Run with as little as it needs.
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    logging:
      driver: json-file
      options:
        max-size: "5m"
        max-file: "3"

volumes:
  qkvm-data:
  qkvm-keys:
  netbird-config:
  netbird-state:
```

**The images beside qKVM's are pinned.** Tailscale's and NetBird's containers hold this machine's identity in the tailnet
and hand qKVM the key of its certificate, so each file names the image it was written with by its digest (the version is
its tag, and the comment above it), never by whatever `stable` or `latest` points to the day it is pulled. To move one
on, look up the digest of the newer version, for every platform at once, and put the version and the digest in its place:

```
docker buildx imagetools inspect tailscale/tailscale:<version>    # its first "Digest:" line
docker buildx imagetools inspect netbirdio/netbird:<version>
```

then `docker compose -f <the file> up -d`. Release notes are on Tailscale's and NetBird's own pages. qKVM's own image is
taken as `docker-compose.yml` takes it, and updated with `docker compose -f <the file> pull qkvm` as described in
[Run it](#run-it).

## How it is protected

- **No account's password is stored.** Each account's password derives (scrypt) a key that
  unlocks the one key every saved KVM password is encrypted with (AES-256-GCM).
- **The saved vault requires a separate server storage key.** The complete settings document,
  including account-key wrappers, device metadata and encrypted credentials, is protected by
  AES-256-GCM with an independent random key outside the data directory. An account password,
  owner recovery key or old inner data key cannot decrypt a copied protected file by itself.
  The server still enforces roles and MFA online. This does not protect against a compromised
  server process or someone who obtains both the data and its key material. Keep the server
  storage key backup separate; losing it cannot be repaired with an account recovery code.
  Logs, history and TLS keys are not covered by the settings envelope. Earlier legacy backups
  remain sensitive and cannot be revoked by migration. See [Security](SECURITY.md).
- **Forgotten password:** *Forgot your password?* on the sign-in page lists the ways back in.
  - *The recovery key* sets a new password for any account and keeps everything else as it
    was. It is shown once when qKVM is set up; an admin can make a new one under
    *Settings > Security*, which cancels the old one. Only a locked copy is stored. Whoever
    holds it can take over any account, so keep it like a password, and not on the computer
    qKVM runs on. It replaces the password only: an account with two-factor sign-in still
    needs its code.
  - *Another admin* can set a new password for you under *Settings > Accounts*.
  - *Starting over:* with neither, `qkvm --reset-password` forgets every account
    and the recovery key, so the first account can be created again. The saved KVM passwords
    were encrypted for those accounts, so they are erased and must be entered again; the
    list of KVMs and the other settings stay.
- **Signing in through an identity provider** holds its ID token to every rule of OpenID
  Connect before anybody is let in on it, and keeps one admin who signs in here: see
  [Sign in with an identity provider](#sign-in-with-an-identity-provider).
- **Signing a program in through the browser** hands nothing to whoever has the link: the
  sign-in goes only to the program that keeps the secret its request was begun with, once, and
  only where the sign-in in the browser still stands. The code is typed, never in the link, so
  that a link somebody sends is not enough; and it is worked out over the address the program
  is connected to, so that a machine between the program and qKVM has to show its own. See
  [Sign the Desktop App in through your browser](#sign-the-desktop-app-in-through-your-browser).
- **Sign-in** uses an HttpOnly, SameSite=Strict session cookie. Repeated wrong passwords lock
  the address they come from out for 30 seconds, doubling up to 15 minutes. Signing in to one
  account does not forgive guesses made at another, and the addresses of one IPv6 network
  count as one.
- **HTTPS from the first request:** started with `--https`, qKVM never serves plain HTTP,
  not even for the first-run setup, and the box in the settings cannot switch it off. With
  `--tls-cert` and `--tls-key` it uses a certificate of your own (from your company's
  authority, say) instead of the one it makes: the files are checked at start, and read
  again at every restart of the listeners, so a renewed certificate is picked up by a restart.
- **Only from where you say:** with `--allow-from` and a list of addresses or networks
  (`--allow-from 192.168.1.0/24,100.64.0.0/10`), qKVM answers those and the computer it runs
  on, and turns everybody else away before there is a sign-in page to guess at. Behind a
  named proxy it is the visitor's address that counts. Given without an address (an empty
  variable in a compose file), the option is an error at start and not "everybody".
- **Behind a reverse proxy,** start qKVM with `--trusted-proxy` and the proxy's address or
  network (`--trusted-proxy 172.18.0.0/16`). It then takes the visitor's address from
  `X-Forwarded-For` and "came over HTTPS" from `X-Forwarded-Proto`, both of which the proxy
  has to send. Without that every visitor looks like the proxy: five wrong passwords by one
  lock everybody out, and the activity log names the proxy. Where no proxy is named, one on
  the same computer is believed as it is (`tailscale serve`, for one), and has to send
  `X-Forwarded-For` as well: one that sends nothing makes every visitor look like somebody
  sitting at that computer, who is let through the first-run setup without the code. That
  also means that any program on that computer can say it is passing on whichever address
  it likes. Once a proxy is named, only what was named is believed: name `127.0.0.1` too if
  one of your proxies runs on the same computer.
- **A proxy that keeps its connections to qKVM open between requests** has to let an idle one
  go sooner than qKVM does, which is 130 seconds after its last answer: otherwise it can send
  a request on a connection at the moment qKVM closes it, and lose that request (a press of a
  power button among them). The defaults of nginx (`keepalive_timeout` in an `upstream` block,
  60 seconds), Traefik (`idleConnTimeout`, 90), cloudflared (`keepAliveTimeout`, 90) and Caddy
  (`keepalive`, two minutes) all do; a value set above 130 seconds does not. (qKVM keeps 1000
  idle connections at once at the most, from everybody together, or a quarter of the open
  files the system allows it where that is fewer, and past that closes the one kept longest
  sooner; a busy wall keeps a few hundred.)
- **Connections on which nobody has signed in** are held to 300 at once, and to 100 from one address
  (or one IPv6 network), so that nobody can use up the computer's memory from outside. If there is
  one too many, the oldest one is closed. A connection on which somebody is signed in is not cut off
  for that. A proxy named with `--trusted-proxy`, and this computer itself, stand for many visitors:
  they are held to the 300 alone. Where the system allows qKVM few open files, it is an eighth of
  those in place of the 300.
- **First-run setup takes a password and nothing else**, so a new qKVM belongs to whoever
  opens it first: choose the password right after starting it. Started with `--setup-code`,
  qKVM asks whoever sets it up from another machine for a code printed in its terminal (or
  its log: `journalctl -u qkvm`, `docker logs qkvm`), so that nobody on the network can
  claim a copy you just started. Use it where others can reach the port before you do.
- **Each KVM's certificate is remembered** the first time qKVM talks to it (like an SSH host
  key). If something else answers at that address later with another certificate, qKVM refuses
  to send it the password and the tile says so; *Settings > KVMs > Edit > Review certificate*
  shows both fingerprints. A server's controller may show the certificate its maker put on
  every board: a server is told apart by the numbers it gives for itself instead, before the
  password goes to it where its controller gives one (see [Servers](#servers)), a PC with
  Intel AMT by its PlatformGUID (see [Intel AMT](#intel-amt)), and a guest of Proxmox, whose
  certificate is its Proxmox's, by its SMBIOS UUID (see
  [Proxmox and virtual machines](#proxmox-and-virtual-machines)).
  A tile moved to another address takes its saved password along only where the device
  there shows that same certificate; anywhere else, and always for a server's controller
  (whose maker may have put one certificate on every board) and for a guest of Proxmox
  (whose certificate is its Proxmox's, or a proxy's, or a wildcard other hosts show too),
  the password or API token is typed again.
- **Give qKVM a host name or address of its own.** A browser keeps what signs it in by host
  name, not by port. Where a device's own page is reached on another port of the name qKVM
  is looked at under (a router that forwards two ports of one name, tunnels to `localhost`),
  the browser would hand that page your sign-in to qKVM, and a device is not trusted with
  that. The wall offers no *Open console* link to such a device and says why. A console link
  is saved with its host written one way; one that a browser and qKVM would read as two hosts
  (numbers written another way, `127.1`) is refused. One that 0.2.0 saved so is kept as it is
  through an edit of the rest of the tile, until it is written again.
- **HTTPS** for qKVM itself is one checkbox (a certificate is made on this computer; its
  fingerprint is shown so you can check the browser's warning). Turn it on whenever qKVM
  listens on the local network. Tailscale already encrypts its traffic, and `--tls-tailscale` gives the wall a
  certificate browsers trust for its tailnet name (see [Over Tailscale or NetBird](#over-tailscale-or-netbird)).
- Every change must come from qKVM's own page (cross-site requests are refused), the page
  runs under a strict Content-Security-Policy, and requests for unknown host names are rejected.
- **Nobody holds a connection for nothing.** One that has not sent a whole request within 20
  seconds is closed, a request's body gets the same, one that asks and then takes nothing of
  the answer for 20 seconds is dropped, and one that was answered is kept for its next request
  for 130 seconds (longer than a proxy in front keeps one, see above) and then closed, 1000 of
  those at once at the most, or a quarter of the open files the system allows qKVM where that
  is fewer (past that, the one kept longest is closed first). The one
  thing in qKVM that is spoken to over a websocket, the live view's line, shows a pass within
  ten seconds or is closed, and is hung up on when it answers no ping, takes nothing off the
  line, or floods it (see [Live view and control](#live-view-and-control)). Wrong passwords
  are checked two at a time at most, so that guessing cannot use up the computer's memory.
- **A KVM is not trusted either.** What a device sends is read only up to a limit, only JPEG
  and PNG data of a sane size is passed on to a browser as a picture, and what a device says
  about itself (name, model, numbers) is reduced to plain short text or a number before it is
  shown or logged. A device cannot send qKVM on to another address, and qKVM talks to it
  directly whatever proxy the computer is set to use for the web (that one is used for
  update checks; alerts go through no proxy, as Alerts says). A broken or taken-over KVM can show a wrong picture; it
  cannot fill the memory of the computer qKVM runs on, or of the browser looking at it, or
  put a page of its own in your browser. One part of that is not qKVM's own to promise: a
  JetKVM's video and its control channel come through a WebRTC library (aiortc), and what a
  taken-over JetKVM could make that library hold or compute has not been measured.
- **Virtual media is root on a machine**, and is kept so: an admin's right, in person, never a
  token's; a confirmation that names the machine and the image, which the request carries and
  is held to, with the machine the list was made of (a tile edited to another machine since
  is refused); every mount, unmount and start from an image in the activity log; images
  read-only; and a device is only ever handed what qKVM itself listed or made, never an
  address somebody typed (a device that fetches an address is a way into the network it stands
  in). On Proxmox nothing is fetched at all: the image is one on its storages. An image carried
  to a KVM's own storage goes through the wall as it comes, never written to its disk, with a
  rule of its own for its length (16 GB) and a minute for each piece; it is hashed on its way,
  and what one cut off left is removed from the KVM. A server's controller, which fetches its
  image by an address, is handed one qKVM made for that mount alone, which answers that
  controller's address alone (and the mount's user and password over HTTPS), for as long as the
  image is mounted, and only the file in the admin's folder that was mounted.
- **The activity log** (*Settings > Activity*) keeps 50 MB, which is some nine months of a
  busy wall, in files of JSON lines in the data folder that are its record, never rewritten:
  one entry a line, with the time, what happened, the address it came from, the account, and
  what it concerned. Where it cannot be written (a full disk), what is asked for is done all the
  same, a power button included, and the log says at its top how many entries are missing
  and since when. A log collector (Filebeat, Vector, Promtail) can follow it from there.
  Started with `--audit-syslog collector.example` (or `host:port`, or `tcp://host:port`),
  qKVM also sends each entry to a syslog collector as it is written (RFC 5424, the entry as
  JSON in the message), so that what was done is known somewhere whoever did it cannot
  reach. This transport is unencrypted UDP or TCP; use a protected local relay for TLS
  forwarding, or a protected management network. The file stays the record: an entry the collector was not there for is not sent
  again, and nothing in qKVM waits for the collector. The page searches it, narrows it to a
  machine, an account, a kind and a time, and downloads it; in the table, a name that begins
  like a spreadsheet formula is written as text. The chapter [Activity log](#activity-log) has
  all of it.
- What every account may look at on the wall is a tile's name, address and console link; how
  qKVM signs in to a device is shown to admins only.
- **Updates are installed only when signed** by the publisher's release key (see *Updates*).
- At start, qKVM says so if a library it runs on is older than the first version without a
  known vulnerability.

## Keeping it running

- **A KVM that is down doesn't slow the others.** It is retried less and less often (up to every
  15 seconds), its tile says when it was last seen, and the other tiles carry on. A KVM that
  reboots is picked up again by itself.
- **Log:** `qkvm.log` in the data folder (rotated at 2 MB, three old files kept) records starts, listener
  changes, KVMs going down and coming back, and errors inside the program. What the web server and the
  libraries have to say goes there too, one line of each kind a minute at the most: a line for every
  request that is none would be the log's history gone in minutes. Sign-ins, refused ones too, are in
  the activity log. `--log-level debug` writes more.
- **Health check:** `GET /healthz` answers `{"status": "ok", "version": "...", "api": ["v1"], "page": "...", "locked": false}`
  without a login, for a monitor or a watchdog. (`"page"` is a mark of the page's own files: a
  browser tab left open across a restart compares it with its own, and fetches the page again
  when they differ.) `"locked": true` means qKVM cannot open the saved device passwords just
  now: it was started with `--locked-start` and nobody has signed in since, or it has not
  been signed in to once since it was set up or its key was changed. It is running, and
  until somebody signs in it cannot reach a single device, so nothing is watched and no
  alert is sent. Have whatever monitors qKVM tell you about it. `"video": "unavailable"`, there
  only then, means that no picture can be made on this computer: the last video worker that was
  to start could not, and none has since (one that only took longer than 15 seconds to start, as a
  computer under load can, counts only when three do so in a row). The tiles whose pictures qKVM makes itself (JetKVMs,
  servers, PCs with Intel AMT, VNC servers, Proxmox guests) say why (`no_video`), and so does
  `qkvm.log`, once.
  On Windows qKVM copies its video libraries to the temporary folder for this, some 120 MB, with
  the first picture after its start, and removes the copy as it stops. Where that fails (the disk
  is full, or a virus scanner keeps one of the files to itself), it takes away what it had copied
  and tries again after 10 seconds, after a minute, and then every five minutes.
- **Carrying on after a restart:** qKVM opens the saved device passwords itself at start, and
  goes on watching, alerting and answering a collector without anybody signing in. A browser
  that signed in with *Keep this browser signed in for 30 days* stays signed in across the
  restart; any other is asked for its password again, as is every visitor: the key opens
  the saved passwords for the program, not the wall for whoever comes by. What makes it
  possible is a key in the data folder (`unlock.key`), made at the first start. The first
  sign-in makes it fit this data folder, and from the next start on it opens it.

  The automatic-unlock key in the data folder opens only the inner credential layer; the
  separate server storage key is always required to read protected settings first.

  - `--unlock-file FILE` keeps the automatic-unlock secret outside the data folder. This is
    separate from `--vault-key-file`, which protects the entire saved settings document.
  - `--locked-start` keeps no automatic-unlock secret. After every restart nothing is watched
    and browsers sign in again before devices are reached. The server still needs its external
    storage key to load settings; a user's password alone cannot open a copied data folder.

  Switching this runtime policy does not revoke old backups or rotate device credentials.
- **Backup and restore:** *Settings > Backups* makes an encrypted backup of the whole wall every day, which
  restores with its recovery kit alone: see [Backups](#backups). To copy the folder by hand instead,
  back up the data directory and the server storage key **separately**.
  Stop the server for a consistent backup including history and audit databases, or use a
  filesystem/database backup mechanism that preserves their transactional state. Restore the
  data and matching key privately, select the key with `--vault-key-file`, and run
  `--verify-vault` before starting the restored service. Then test private sign-in/MFA and
  device connectivity in an isolated acceptance environment. Accounts and their passwords
  are preserved. Account recovery codes cannot reconstruct a lost server storage key.
  See [the storage key](SECURITY.md#the-storage-key).
- **How large:** the largest wall run so far had 13 real KVMs for a night, and 44 stand-ins for
  an hour with a picture a second each: about 40 % of one processor core and 130 MB of memory,
  steady. Each tile that is being looked at costs the KVM one picture a second and qKVM
  little; a JetKVM costs more (see [JetKVM](#jetkvm)). Nothing is known yet about hundreds.
- **Memory on Linux:** with glibc, every wall of 0.4.0 keeps malloc to two arenas and a trim threshold
  of 131072 bytes (as `MALLOC_ARENA_MAX=2` and `MALLOC_TRIM_THRESHOLD_=131072` say), however it came to
  0.4.0: pip, the service, the image, or an update from inside the app. Memory it frees piles up more
  slowly over the days. Set either yourself (the unit's `Environment=`, `docker run -e`, or
  `GLIBC_TUNABLES`) and qKVM keeps yours.
- **Settings file:** every change is written atomically, and a second copy of what was just
  saved is kept as `qkvm.bak` next to it. If `qkvm.json` is ever unreadable or gone (storage damage
  or a start that was cut off), qKVM starts from that copy, sets a damaged file aside
  and says so. The copy is of what was saved last, not of what was there before: nothing that
  was taken away (an account, a token, a password) comes back by it. A change that cannot be
  saved (a full disk) is refused and taken back, and the answer says so.
- **One copy per data folder:** a second `qkvm` pointed at the same folder refuses to start,
  so typing `qkvm` while it is running already does no harm.
- **After changing the program's files by hand, restart it.** The page is loaded into memory
  at start, so a browser always gets the page that matches the running server. (Updates
  installed from inside the app restart it for you.)
- **Start it with the system (Linux):** a systemd unit does it. With qKVM installed in an
  environment of its own (`python3 -m venv /opt/qkvm`, then
  `/opt/qkvm/bin/python -m pip install --upgrade pip` and
  `/opt/qkvm/bin/python -m pip install qkvm`),
  this as `/etc/systemd/system/qkvm.service`:

  ```
  [Unit]
  Description=qKVM
  After=network-online.target
  Wants=network-online.target

  [Service]
  ExecStart=/opt/qkvm/bin/qkvm --data-dir /var/lib/qkvm --vault-key-file /var/lib/qkvm-keys/vault.key --https --setup-code
  DynamicUser=yes
  User=qkvm-web
  Group=qkvm-web
  StateDirectory=qkvm qkvm-keys
  StateDirectoryMode=0700
  UMask=0077
  CapabilityBoundingSet=
  ProtectKernelTunables=yes
  ProtectKernelModules=yes
  ProtectControlGroups=yes
  Restart=on-failure

  [Install]
  WantedBy=multi-user.target
  ```

  and `systemctl enable --now qkvm`. It runs as a user of its own that can write to
  its private data directory at `/var/lib/qkvm`, separate key directory at `/var/lib/qkvm-keys`,
  and private temporary files. Back up the two state directories separately. The code
  asked for at the first-run setup is in `journalctl -u qkvm`. Use a service identity
  that is not an existing login account: `DynamicUser=yes` reuses an account if its
  name already exists, including that account's supplementary groups. Do not use an
  administrator or an account in `sudo`, `docker` or `lxd` for the web service.
  The unit above uses `qkvm-web`; choose another unused name if that is already an account.
  These restrictions allow ordinary outbound device connections and application updates;
  they do not provide access to host administration tools. An explicit TLS proxy setup
  may replace `--https`, while retaining the protected first-run setup.

  It carries on by itself after a restart. To keep the key that makes that possible out of
  the data folder and its backups, make one that only root can read and hand it to the
  service as a credential, which no other user of the computer can see:

  ```
  install -d -m 700 /etc/qkvm
  head -c 32 /dev/urandom | base64 > /etc/qkvm/unlock.key
  chmod 600 /etc/qkvm/unlock.key
  ```

  then add `LoadCredential=qkvm-unlock:/etc/qkvm/unlock.key` under `[Service]`, and
  ` --unlock-file %d/qkvm-unlock` to the end of the `ExecStart` line. Sign in once, and from
  the next restart on it is this key that opens the saved passwords.
- **Start it with Windows:** one way is a task that runs at log-on, made in PowerShell:

  ```
  schtasks /Create /TN "qKVM" /SC ONLOGON /RL LIMITED /TR "pythonw -P -m qkvm"
  Set-ScheduledTask -TaskName qKVM -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries)
  ```

  The second line keeps Windows from stopping it: a task made with `schtasks` alone is ended
  after three days, and on a laptop as soon as it runs on its battery.

  qKVM comes up watching; a browser shows screens once someone has signed in there. Started this way there is
  no terminal: what it would say there is in `qkvm.log` in the data folder (the setup code
  too, where it was started with `--setup-code`), and it is stopped with `qkvm stop` from
  any terminal. Started as a Windows service, by a task that runs whether anybody is signed in
  or not, or over SSH, qKVM shows pictures as well since 0.4.0; before, it could make none there
  (each video worker is given a desktop of its own now: see [SECURITY.md](SECURITY.md#native-video-isolation)).

## Updates

*Settings > Updates* shows the running version, checks GitHub for a newer release, shows its
notes and installs it. By default qKVM asks GitHub once a day and shows an **Update**
button in the top bar when there is something new; installing is always your click, and asks
for your password again.

- **What a check sends:** one request to GitHub's public API for the newest release. Nothing
  about your KVMs. Turn the daily check off in the same place if you'd rather not. Its answer
  is waited for a minute at the most, and the package checked against this copy two more.
- **How an install works:** the release is downloaded, its signature and checksum are
  checked, and it is unpacked into `updates/<version>/` in the data folder, next to the running version,
  with the libraries it brings (below). A throwaway process of the same Python then loads it, and only
  then is it named the version to start. qKVM then restarts itself on it. One install at a time; a
  page closed meanwhile leaves it running, and one cut off by a stop says so in the activity log.
- **Only signed releases are installed.** The public half of the publisher's release key is
  built into the program, and a release that does not carry a valid signature is refused. A
  copy built without a release key tells you about new versions and leaves installing them
  to you, unless it is started with `--allow-unsigned-updates`, which accepts a release
  checked by its checksum alone.
- **If the new version won't start,** qKVM goes back to the previous one by itself.
  `qkvm --roll-back` does the same by hand.
- **It brings the libraries it needs** (since 0.3.0's updater). Each release lists, in a file its
  signature covers (`qkvm-<version>-libraries.json`), the exact wheels of every library it was tested
  with, for Python 3.11 to 3.14 on Linux x86-64 and ARM64 (glibc) and on Windows x86-64. A version
  installed in place runs exactly that set: a library your Python already has at that version is
  used from there, one the running version brought is copied from its folder, and every other one
  is downloaded from PyPI's file host (files.pythonhosted.org) by the address the signed list
  gives, held to its checksum, and unpacked into `updates/<version>/lib`. No pip, no package
  index and no build is run, and your Python's own libraries are never changed. *Settings >
  Updates* says what an update brings and how much it downloads before you install it.
- **Where an update cannot be installed in place,** qKVM offers no install and shows the pip
  command for your installation instead (`/opt/qkvm/bin/python -m pip install --upgrade qkvm`,
  say): a computer the release has no build for (macOS, Alpine, 32-bit systems, a free-threaded
  Python, a Python outside 3.11 to 3.14), a release that lists no libraries (one made before 0.3.0,
  or a fork's) and needs newer ones than this computer has, or a version that does not load in
  that trial. pip works at any other time as well; qKVM runs whichever of the two is newer. An
  installed update checks its requirements again before opening the data folder, and a version
  whose libraries were brought for another Python (one upgraded under it) goes back to the
  version before it by itself.
- **Where the data folder is open to others,** qKVM offers no install either: it says what is open and
  what to do about it, and offers the update at the next check once that is done.
- **Disk space:** a version with its libraries takes up to about 150 MB in the data folder (Linux;
  about 100 MB on Windows), and two versions are kept, the running one and the one to go back to.
  An install needs twice what it unpacks, plus 100 MB, free, and says so before it downloads
  anything. **Backups may leave `updates/` out:** it holds only program files and libraries that
  can be downloaded again, no settings (without it qKVM starts the version pip installed).
- **A container is updated by replacing its image**, not from inside: the app tells you when
  there is a new one.
- **Each release lists what it brings in** (0.4.0 on), in `qkvm-<version>-sbom.cdx.json` beside
  its other files on GitHub: an SBOM in CycloneDX 1.5 of every library that installing the
  version brings in, for each Python and system it is built for (the libraries its signed list
  names), with each one's version, licence where its metadata says it, a package URL
  (`pkg:pypi/...`) and the SHA-256 of its wheels. `SHA256SUMS` lists it, and `SHA256SUMS.sig`
  signs that list. To check a copy you downloaded, put `SHA256SUMS` and `SHA256SUMS.sig` beside
  it and run, where qKVM is installed,
  `python -m qkvm.release verify --signed SHA256SUMS qkvm-<version>-sbom.cdx.json`: it checks the
  signature with the publisher's key built into qKVM, and the file's checksum. (The container
  image carries an SBOM of its own; see [Security](SECURITY.md#checking-what-you-install).)

### Which versions get fixes

- **Before 1.0, only the newest release gets fixes**, security fixes too: they come as the next
  release (after 0.6.1 that is 0.6.2 or 0.7.0), and nothing is carried back to an older line, so
  that the program can move fast. An older release gets none: update (it is made to be easy, below).
- **Long-term support starts with 1.0**: from then on some minor versions are kept with
  security fixes for a stated time while newer ones come out, as large projects keep their
  long-term-support releases. Which ones, and for how long, is said here when 1.0 comes.
- **A security fix is announced** by a GitHub security advisory on
  [qkvm/qkvm](https://github.com/qkvm/qkvm/security/advisories) (with a CVE where one is
  given), a *Security* part in its version's chapter of CHANGELOG.md, and the release itself,
  which every wall that checks for updates shows with its **Update** button. Watch the
  repository's releases or advisories on GitHub to hear of them without a wall.
- **An update works from every release of the minor version before it** and of its own: in
  place, with pip or by a new image. To 0.6.1 it works from every release from 0.3.0 on. From an
  older release, go to the newest release of each minor version between first (from 0.2.2: to
  0.3.2, then on). What those releases saved (settings, the vault, exports) is carried over by
  the program itself, and a test opens a data folder made by the newest release of the minor
  version before.
- **Going back to the release an update came from** (by itself, where the new version does not
  start, or with `qkvm --roll-back`) finds what that release saved. What only the newer version
  has (a second alert destination, say) it does not see. A release before 0.6.0 sends a KVM that
  asks for a two-factor code its password alone, and its tile says *Login rejected*: the password
  is right, so leave it as it is, or take that KVM off the wall before you go back.

There is no promise of a response time; see [Security](SECURITY.md) for how to report a problem.

### Publishing releases

Releases come from the GitHub repository named in `DEFAULT_REPO` at the top of
`qkvm/update.py`, which is `qkvm/qkvm`. Until that repository has a release, the
app says there is nothing newer.

1. A fork that publishes its own releases sets `DEFAULT_REPO = "owner/name"`. Use only a
   repository you control: whoever can publish a release there can run code on every copy
   that installs it.
2. Make a signing key with `python -m qkvm.release keygen release-signing.key`, put the
   printed public key in `RELEASE_KEYS`, and keep the key file out of the repository (the
   `.gitignore` leaves `*.key` out). Copies built with it install a release only if it is
   signed with that key; a copy built without one does not install updates by itself. Either
   sign on your own machine (`python -m qkvm.release sign release-signing.key SHA256SUMS`)
   or let the workflow sign: store the key's contents as the secret `RELEASE_SIGNING_KEY` of
   an environment called `release` (Settings, Environments). Not as a secret
   of the repository, which any workflow on any pushed branch can read. The workflow has
   three environments, each holding what one job needs and named by that job only, so that
   no job can reach another's secret: `release` holds RELEASE_SIGNING_KEY only (the job
   `sign`); `registries` holds DOCKERHUB_USERNAME and DOCKERHUB_TOKEN only (the job `image`);
   `pypi` holds no secret, as PyPI trusts this workflow in that environment (the job `pypi`).
   Every one of the three environments, release, registries and pypi: deployment branches
   and tags set to tags matching `v*` only (no branch), and a required reviewer, the
   project's maintainer, who approves each job that names it, with "Prevent self-review" off
   on all three (the maintainer both pushes the tag and approves, and would otherwise be
   refused). Both are required, not a choice: no job reaches a secret, or publishes, unless a
   person let it in that run (GitHub may or may not ask again when a job of it runs again),
   on a version tag.
   From the state of 2026-10-26 (`release` and `pypi` made so, the Docker Hub secrets still
   in `release`), set it up once, in this order:
   1. Create the environment `registries`: deployment branches and tags "Selected branches
      and tags" with one rule of type Tag, pattern `v*`, and no branch rule; required
      reviewer pypv, with "Prevent self-review" off (pypv both pushes the tag and approves,
      and would otherwise be refused).
   2. Add the secrets DOCKERHUB_USERNAME and DOCKERHUB_TOKEN to `registries`: a token that
      may push to the image's repository, and the name it signs in with. Either a personal
      access token, with Read & Write, of an account that may push to that repository, with
      that account's name as DOCKERHUB_USERNAME: such a token reaches everything its account
      may, so make it an account kept for this alone, with write access to that repository
      only (where the repository belongs to an organization, a member of it given write access
      to that repository and to nothing else); or, where the repository belongs to an
      organization whose Docker plan has them, an organization access token that may push to
      and pull from that repository only, with the organization's name as DOCKERHUB_USERNAME.
   3. Delete DOCKERHUB_USERNAME and DOCKERHUB_TOKEN from `release`, leaving only
      RELEASE_SIGNING_KEY there.
   4. Keep no repository- or organization-level copy of any of the three secrets: those can
      be read by any workflow on any branch that is pushed.
   5. `DOCKERHUB_IMAGE` stays a repository variable (`qkvm/qkvm`); without it the image goes
      to ghcr.io only.
   6. The ghcr.io package qkvm/qkvm gives this repository write access (the package's
      settings, "Manage Actions access", role Write), unless this repository's workflow made
      the package, which then has it already.
   7. Turn on immutable releases before the first draft is published (Settings, General).
   8. Then push the tag, as step 3 below says.

   The workflow uses the key in a job of its own that installs nothing at all: the runner's
   own openssl signs (`python -m qkvm.release publish --openssl`, the very signature the cryptography library
   makes), and an openssl that does not sign as RFC 8032 says is refused. It refuses to
   publish a version that has a key built in unsigned, or signed with another key.
   To change the key later, take two releases for it: one that has both public keys in
   `RELEASE_KEYS` and is signed with the old key, and from the next one on the new key. A
   copy installs only what a key it already has signed, so a release that swaps the key in
   one step passes the workflow and is refused by every copy that is to install it.
3. To cut a release: the test run of the commit to be released is green in every job of
   `.github/workflows/tests.yml` (both systems, every Python, the page in a browser). Set
   `__version__` in `qkvm/_version.py`, write the version's chapter in `CHANGELOG.md`, commit,
   get that commit onto `main`, and push the tag `v<version>` on it (only the organisation's
   admins may make `v*` tags, and nobody may move or delete one). On the tag,
   `.github/workflows/release.yml` refuses a commit that is not on `main`, requires a
   successful Tests workflow for that exact commit, refuses a tag that does not match the
   version in the code, builds the wheel and source archive with build tools pinned by hash
   (`.github/security/build-requirements.txt`) and checksums them at once, and runs the test
   suite once more against the wheel installed by itself (on Linux, with one Python), in a job
   of its own, on a copy held to those checksums; the source archive must hold the tested
   wheel's code file for file, and the wheel nothing but `qkvm/` and its own `dist-info`. It audits the installed wheel, and builds, runs
   and scans both container architectures, before anything is signed. The container policy
   blocks every Python advisory, every fixable OS advisory, every critical advisory, and high
   OS advisories without a current, exact, reviewed exception; unfixed lower-severity OS
   findings remain visible in the retained report, and the native libraries inside the image
   that the scan cannot see are held to the minimums kept in the repository. The policy and
   temporary exceptions are described in [.github/security/README.md](.github/security/README.md).
   It also locks the libraries (`.github/security/make-libraries.py`, with pip and packaging pinned
   by hash): for every Python and system an update is installed in place on, the exact wheels of
   every library the version runs (by the markers of that Python and system, not of the one the
   lock is made on), each held to the checksum PyPI gives, in
   `qkvm-<version>-libraries.json`. The package job and the image are installed from that lock, and
   the suite runs against it on Linux x86-64 and ARM64 and on Windows, with Python 3.11 to 3.14,
   before anything is signed; every library it names is audited.
   The same job makes the release's SBOM, `qkvm-<version>-sbom.cdx.json` (CycloneDX 1.5;
   `.github/security/make-sbom.py`, Python's own library alone): it installs each target's lock and
   the wheel as pip installs them there, from the wheels it downloaded (nothing is fetched, nothing
   of a wheel runs), and reads the metadata of what is installed; what each target holds must be
   what the lock names, library for library.
   Then it signs `SHA256SUMS` (of the wheel, the source archive, the lock, the SBOM and `qkvm-<version>-image.json`,
   the record of what each architecture's scan saw) with openssl in a job that does only that,
   checks the signature with the cryptography library (what every installed copy checks with)
   in a job with no secret, and only then makes a **draft** release of the tag
   with all of them and `SHA256SUMS.sig` attached, reads every file back from the draft and
   checks it against the signature. Nothing has gone to PyPI or a registry yet.

   If a job of the tag's run fails, use Re-run failed jobs: the jobs that failed run again
   with the jobs that wait for them, and the jobs that passed keep what they made (GitHub
   keeps a passed job's outputs and artifacts for the attempts after it). Every upload
   replaces one of its name, and the draft holds the image archives to the IDs each image job
   handed on in its latest successful run, letting an earlier attempt's be. As the signed files are
   kept one day only (a valid signature over a build nobody has published yet is no file to
   leave lying about), when `signature` or `draft` is to run again more than a day after
   `sign` ran, open the job `sign` and use Re-run this job: it signs anew, and `signature` and
   `draft` run after it (GitHub runs again the jobs that wait for the one it runs again).
   GitHub may or may not ask again for the approval of an environment when a job that names
   it runs again; where it does not, the key then signs again, in a run a person already let
   it sign in, the same bytes held to the same hashes, and the rule that no job reaches a
   secret unless a person let it holds for each run, not for each attempt of it. A draft job
   that failed after it made the draft leaves that draft: delete it before the job runs
   again, and never publish it. A run can be run again within
   30 days of the tag, which is as long as GitHub lets a run be run again; after that, only a
   new version makes a draft. Never, once the tag has a draft or a published release, use
   Re-run all jobs in the tag's run, or run `images_amd64` or `images_arm64` again, or a job
   they wait for (`tested_commit`, `build`: Re-run this job on either runs the image jobs
   again too, as it runs again every job that waits for it): the image jobs would put new
   archives in the place of those its signed record names (or beside them, where GitHub
   keeps both; a download by name then takes the newest), and the publication would refuse
   them. Done anyway while the tag has only a draft, `sign` runs again with the new archives
   and signs them: delete the draft, then use Re-run failed jobs for the `draft` job that
   stopped on it (more than a day after `sign` ran, Re-run this job on `sign`). Done once the
   release is published, the archives its signed record names are replaced (every upload
   replaces one of its name), and that version is lost: the publication refuses it, and only
   the next version can be published. Never make, change or add to a release of the tag by
   hand. The container archives the
   publication pushes are kept with that run for 90 days, so the repository's artifact and
   log retention (Settings, Actions, General) must be at least 90 days: a shorter one cuts
   them short.
4. Review the draft (its files, and its text: write what the version brings) and publish it.
   Publish only a draft whose run is green: a draft can exist although a check after its
   making failed (the run then says so, in red).
   Publish it yourself, in the browser or with your own `gh`: a release published by the
   workflow's own token starts nothing. Publish it as a final release: one ticked
   "Set as a pre-release" is refused before anything goes out, and run again it is refused
   again (the publication's run keeps what the release was when it was published); the
   release is immutable by then, so only a new version mends it. Its publication runs the second half of the workflow.
   First, with no secret, every file of the published release is checked against the signature
   (a file the signed list does not name stops it, so add none to the draft), and the container
   archives the signed image record names, kept by the tag's run, against the checksum and
   digests the scan saw; nothing goes anywhere unless all of it holds. Then the registries get
   those archives, and every tag is read back; last, PyPI gets the wheel and source archive
   taken from the published release, after each is checked against the signed `SHA256SUMS`
   (an image can be pushed again, an upload to PyPI is for good). The archives are kept for 90
   days: publish the draft before the date its text gives. The image tags `latest` and `X.Y`
   move only to the newest released version (of all, and of its line); a fix to an older line
   gets its full version and its line's tag only. That is decided right before they move, in
   one image job at a time across every version: publish two versions close together and the
   second waits for the first. GitHub keeps one waiting job there: should a third queue while
   one runs and one waits, the one that was waiting is cancelled, before it started, and the
   third waits in its place. Look for an image job cancelled that way; Re-run all jobs of
   that publication's run mends it. GitHub's own "Latest" label is yours: the
   publish page's "Set as the latest release" box decides it, and it is what every installed
   copy asks GitHub for (`releases/latest`) to find an update. Untick it when you publish a
   fix to an older line after a newer version; the workflow warns where the label is not on
   the newest version. A published release is immutable (turn on immutable releases
   in the repository's settings): no file of it is changed afterwards, by the workflow or
   anyone, and a mistake is mended by the next version. What the publishing accounts need set
   up once is written at the top of the workflow.

   If a job of the publication's run fails, mend what it says and use Re-run failed jobs in
   that run (the publication's run, not the tag's): that is safe for each of its jobs.
   `published` failed: nothing has gone anywhere; run again, it checks everything again
   (archives that expired, or a release published as a pre-release, fail again, and only a
   new version mends those). `image` failed (on a first release most likely a wrong Docker
   Hub token or a ghcr.io package without write access for this repository; `pypi` is then
   skipped): mend the setting and run it again; it holds the archives to the signed record
   again, pushes them by their digests (an image can be pushed again), names the tags anew
   and reads them back, and `pypi` runs after it. `pypi` failed: run it again; it takes the
   files from the published release and holds them to the checked list again, so it sends
   the very same bytes. PyPI never takes a second, different file under a name it has had,
   even one deleted since; the same file sent again is, as far as is known, answered as one
   it has already, not refused.
5. The project's sites (the documentation is this README, page by page) are built after the
   release, not before: their build refuses to go out while the version in `qkvm/_version.py`
   is not on PyPI and published as a GitHub release yet, so that no page says
   `pip install qkvm`, or links to a release, for a version nobody can have.

## Command line

```
qkvm                             # run it here, in this window, until it is stopped (Ctrl+C); `qkvm start` is the same
qkvm status                      # is a copy running with this data folder, since when, where does it listen, and how large are the history and the activity log
qkvm stop                        # end the copy that runs, from any window
qkvm restart                     # have it started again, where it runs
qkvm --restore FILE --backup-key KIT --data-dir NEW   # a wall back from its backup, into an empty folder (see Backups)
```

`status`, `stop` and `restart` are about the copy that already runs, whatever it was started
from: a window that has since been lost, or none at all (a task at log-on). They find it
also where it was started with `--data-dir`: qKVM notes such a folder in `.qkvm` in your home
folder (`elsewhere.json`) when it starts. With two walls running, or one that runs as another
user, say which: `qkvm stop --data-dir D:\qkvm-data`.

These three only look: they run nothing that lies in the folder they are asked about (not an
installed update either), make and change nothing in it, and take nothing a file in it says
at its word. `stop` and `restart` leave one small file there, which the running copy picks
up. That is also the whole of who may stop qKVM: **whoever can write to its data folder**,
and whoever can write there can change its files as well. Keep the
folder writable by the account qKVM runs as and by nobody else; qKVM says so at start when it
is not, with what to do, and runs no update from a folder others may write. The folders above
it count as well: who may write one of them can put another in the data folder's place. On Linux
and macOS every start names those that others may write or another account owns, with what to do
(`chmod go-w`, or `chmod +t` where others have to go on writing there), and starts all the same.
On Windows nothing is asked of you for them: an installed update runs from the very folder that
was looked at. (Where a link or a mapped drive leads to the data folder, that is the folder's
own path, and an update is installed and run only where that is short enough for Windows, some 150
characters; the update and every start say so where it is not, with what to do: with qKVM stopped,
move the folder to a shorter path, and `<data folder>.keys` with it, under the new name.) What
qKVM makes is yours alone from its first moment: on Windows the data folder, `<data folder>.keys`
beside it (where the storage key is kept), the key and every file it writes in them are yours,
SYSTEM's and the Administrators'. A folder it finds is used as it is found and never changed,
by any command, on Windows as on Linux (made elsewhere, on another drive say, or reached
through a junction): every start says what it lets others do, with the line that changes it,
for you to run. On Windows the lines are for Command Prompt, and the start says so; where a path
holds a `$` or a backtick, which PowerShell would read as something else, it gives the
PowerShell form as well (each path in single quotes, a removal by PowerShell's own
`Remove-Item -LiteralPath`, a link by `[System.IO.Directory]::Delete`, never through `cmd /c`).
For a folder open to others:

```
icacls "D:\qkvm-data" /inheritance:r /grant:r "PC\you:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

with the account qKVM runs as in place of `PC\you`. It sets the folder's own entries, which
what is in it takes from it; it has no `/T`, which would follow a junction inside out of the
folder. An entry given on the folder itself stays through that line: the start names it and
gives its own, `icacls "D:\qkvm-data" /remove:g *S-1-5-...`. A link on the way (a junction to
the folder, say) is set by a line of its own with `/L`, the link and not where it leads, and
the folder it leads to by its own. A folder another account owns is that account's to change:
in an elevated console, `icacls "D:\qkvm-data" /setowner "PC\you"` gives it to the account
qKVM runs as, and `icacls "D:\qkvm-data" /grant "PC\you:F"` lets that account use it (owning a
folder or a file lets nobody read it by itself; where it is open to its owner by an entry for
OWNER RIGHTS, as Python makes a private folder and 0.2.0 made its data folder, Windows turns
that entry off when the owner is set);
`takeown /F "D:\qkvm-data"` gives it to the console's own; none goes into what is in it. Or run
qKVM as that account. A drive formatted FAT or exFAT keeps no permissions at all: keep
the data folder on NTFS.

Stopping it this way is the same as Ctrl+C: connections are closed, the log says so.
`qkvm status` ends with status 0 when qKVM runs and 3 when it does not, for a script. Where
a service manager or Docker starts qKVM, stop and restart it there: they would only start it
again.

And what it can be started with:

```
qkvm --data-dir D:\qkvm-data     # where settings live (default: .qkvm in your home folder)
qkvm --bind local,tailscale      # override where it listens: local, tailscale, lan, all or an IP
qkvm --port 9000
qkvm --setup-code                # first-run setup from another machine asks for a code printed here
qkvm --https                         # HTTPS from the first request, with a certificate made here
qkvm --tls-cert qkvm.pem --tls-key qkvm.key   # ...or with a certificate of your own
qkvm --tls-tailscale                 # ...and Tailscale's own for this computer's name.ts.net (see Over Tailscale or NetBird)
qkvm --allow-from 192.168.1.0/24    # answer these addresses only (and this computer)
qkvm --trusted-proxy 172.18.0.0/16   # a reverse proxy in front of qKVM (see How it is protected)
qkvm --unlock-file /etc/qkvm/unlock.key   # keep the key that carries it on after a restart here, not in the data folder
qkvm --locked-start                  # require sign-in after restart; the separate server storage key is still required
qkvm --vault-key-file /secure/qkvm.key # separate server storage key; back it up separately
qkvm --verify-vault --vault-key-file /secure/qkvm.key  # offline paired data/key verification
qkvm --sso-header Remote-User        # sign in whoever the named proxy has signed in (see Accounts)
qkvm --audit-syslog collector.example   # send the activity log on to a syslog collector as it is written
qkvm --log-level debug           # debug, info (default), warning or error
qkvm --update-repo owner/name    # get updates from another GitHub repository
qkvm --allow-unsigned-updates    # only for a copy built without a release key (see Updates)
qkvm --roll-back                 # go back to the version before the last in-app update
qkvm --reset-password            # forget every account (and the saved KVM passwords)
qkvm --disable-2fa NAME          # switch two-factor sign-in off for one account
qkvm --version
```

`--bind` and `--port` take priority over what is saved in the app. `python -P -m qkvm` is the
same command, for where `qkvm` is not on the path. (`-P` keeps Python from looking for the
program in the folder the command is typed in before it looks where it was installed: without
it, a folder called `qkvm` lying there, or a file there with the name of one of Python's own,
would be run in its place.)

`qkvm` starts the program as a child process and watches it, which is what lets it restart
after an update. Closing or killing the starter stops it as well. Only one copy runs with a
data folder: a second one says which process holds it and since when, and how to stop it.

## Limits

What has been tried, and how. There are three tiers: *tried on a real device*; *tried against
the maker's own emulator or capture* (a program or a recording the maker publishes of what
its controller answers, run on a developer's PC and on every push); *built from the standard*
or from published source, and tried on a stand-in laid out like it.

Beside these records, the maintainers have tested on their own devices, in the Web App and in
the Desktop App: the GL.iNet Comet and Comet X, a Fingerbot paired with a Comet, PiKVM, the
JetKVM with its ATX extension, and servers with AMI MegaRAC controllers of ASRock Rack and
Gigabyte. Where a record below says something was not tried, it speaks of the run it records.
Supported hardware in the documentation (https://qkvm.com/docs/web/limits) says what each app is
tested with.

| Device | State |
|---|---|
| GL.iNet Comet (GL-RM1, GL-RM10), GLKVM firmware | Used daily on real devices: picture, status, actions. ATX board, heard on the KVM's line for events, and keyboard and mouse in the live view: tried on a real device (see below). A Fingerbot paired with it: tried on a real Comet with a Fingerbot on a desk, pressing nothing (see below), and tested since by the maintainers on their own devices |
| GL.iNet Comet X (four ports) | Real device: picture, status, port switching |
| JetKVM | Real device: picture, status, sharing with its own page, restart, keys, typed text, saved actions, keep-awake, the live view with keyboard and mouse, over its `hidrpc` channel and over JSON-RPC; a key and a mouse button held as its own page takes the viewer and as a connection ends; the ATX extension's short press and its lights (see below); virtual media (see below). Tested by the maintainers on their own JetKVM: the ATX extension's long press and reset, Wake-on-LAN, a password, HTTPS. A firmware without `hidrpc` and typed text in a layout other than US only against a stand-in |
| Stock PiKVM, and other KVMs with PiKVM's `kvmd` interface | kvmd's own test environment, kvmd 4.226 with ustreamer 6.67 (a video loopback and the GPIO mockup in place of a Pi's capture and pins): sign-in, the tile, its picture, the status, keys, typed text, keep-awake, the power and reset buttons and the power light, the network search, the live line with its pictures and with kvmd-media's H.264, keyboard and mouse over it, the history: see below. A real PiKVM V4: the tile, its picture, the status, the network search, the live line with its H.264, keys, typed text and the pointer, keep-awake, and virtual media; in that run its power and reset buttons were not pressed (the maintainers have pressed them since, and started a computer from an image, on their own PiKVM), and its power light could not be read on the test machine's board (see below) |
| Servers through Redfish, AMI MegaRAC controllers | Real boards of two makers: see below |
| Servers through Redfish, Dell iDRAC9 | Dell's own capture of an iDRAC9 (firmware 7.20.10.05, from `dell/iDRAC-Redfish-Scripting`), served by DMTF's Redfish-Mockup-Server 1.3.0: sign-in and out, status, temperatures and fans, the locator light, the power actions it offers; no real iDRAC yet |
| Servers through Redfish, HPE iLO 5 | HPE's own `ilo-redfish-emulator` v1.1.0 (an iLO 5 on a DL360 Gen10 Plus): the same, and the power actions carried out; no real iLO yet |
| Servers through Redfish, OpenBMC | Built from bmcweb's source (its names, the newer shape of the sensors, where its console is and the console `/kvm/0` itself, its firmware inventory) and tried on a stand-in laid out like it, the console's pictures included, and against OpenBMC's own romulus image in QEMU (a build of its master branch of October 2026) on a Linux machine: signing in, the controller and its firmware's version, the server's power, where its console is, and the console's sign-in with the session (refused without one); that image has no console, so no picture came from a real OpenBMC, and no key went to one; the run in QEMU is written for every push and passed on GitHub |
| Virtual machines on Proxmox VE | A real Proxmox VE 9.2 (a throwaway one, with Alpine Linux guests): the guests a token may see listed and added, a running guest's screen on the tile, enlarged and live, letters typed at its login prompt and taken back, a stopped guest switched on, asked to shut down (not heard: nothing in it answers ACPI) and stopped, twenty guests' consoles held at once, a guest deleted and another made under its number refused; a stand-in for what was not met there (a guest moved to another node, a token that lacks a right, Proxmox misbehaving). Containers are not shown |
| Virtual machines on libvirt, QEMU, Unraid | As VNC servers (above): a libvirt guest's console (libvirt 11.3, QEMU 10.0, no password) was looked at so, its name and its screen; Unraid's VM form was read in its documentation, not tried |
| An iDRAC's own VNC server | As a VNC server, `vncs://` where its encryption is on: built from Dell's documentation, not tried |
| XCP-ng, Citrix Hypervisor, VMware ESXi, Hyper-V | Not supported |
| Servers through Redfish, the standard itself | DMTF's own example (DSP2043 `public-rackmount1`, in Redfish-Mockup-Server 1.3.0), and sushy-tools 2.2.0, whose stand-in server really goes on and off a few seconds after it is told: on, shut down, power cut and reset, each seen to happen |
| Servers through Redfish, other controllers (Supermicro, Lenovo XCC and the rest) | Expected to work where they follow the standard; not tried, and no emulator or capture of theirs is published |
| Business PCs with Intel AMT (vPro Enterprise) | Tried on real machines (a recent Intel AMT, admin control mode, no consent): its state, power state, what it is and how it was set up; its KVM switched on and off from the wall; its screen on the tile, enlarged and live, and the still every five minutes of a tile only shown; keys, typed text and the pointer, and nothing held after keyboard and mouse were given back with a key down; every power button. Against a stand-in only: client control mode and consent, the plain port, the network search: see below |
| VNC servers (QEMU and libvirt guests, TigerVNC, TightVNC, RealVNC, x11vnc, a controller's own VNC server) | Built from RFC 6143 and tried against a stand-in; the reader against TigerVNC's `Xvnc` and QEMU's own server by the test written for GitHub, passed on Linux and on GitHub; a libvirt guest's console as a tile (above). TightVNC, RealVNC, x11vnc and a controller's own VNC server not tried |
| Sipeed NanoKVM, IPMI without Redfish | Not supported |

- A GL.iNet Comet's ATX power board was tried on a real device, wired to a PC's power and
  reset pins and its power light. Every button was pressed from the wall and its effect seen on
  the Comet's picture and in the board's word: a short press on the running PC (Windows shut
  down, and was off some fifteen seconds later), a short press on the PC that was off (it
  started, the maker's logo and then Windows; the board said so after about four seconds), reset
  (it restarted), and holding the button (the picture went at once and the power some seconds
  later), the last with a second press sent a second later, which was refused. The tile, the live
  line, the history, the activity log and an alert were looked at while the PC was off and while
  it started, and a run over a selection with its tick and its pacing was made from the page. The
  board said the PC's power in a word of its own while kvmd's power light stayed "off"; answered
  a press at once and held the button on (its `busy` said half a second whatever the hold;
  `wait=1` was answered with an error and pressed nothing); and told whoever asked while it
  answered somebody else that there was no board. What the wall does with each is said under
  *Using it*. One PC is one: another computer's power light may be wired otherwise, and a stock
  PiKVM's board was tried only so far as is said below.
- The same Comet's board was then heard on its line for events, as the wall now hears it: the
  Comet read its board for that line about every second and a quarter and said it there when it
  had changed (once, and nothing more for as long as nothing changed), "on" four and a half seconds
  after a press on the PC that was off (and the wall answered the press in the same moment),
  "off" some seventeen seconds after a press that shut Windows down (0.4 s after a question
  asked once a second had said it); it said "no board" for a second and a quarter every six
  while a script asked the board once a second beside it, and for as long as two scripts asked
  ten times a second. Its `busy` was never seen in two presses. Three times a line was opened to
  the Comet's events while the PC slept, and it woke within seconds (3.6 s the time it was
  timed); twice more it did not, some minutes after the Comet had begun to say its board was
  gone. Held open, a line did not keep the PC awake: it went to sleep seven minutes later with
  the line open. Whether opening the line wakes it is not settled; qKVM opens none for the board
  alone. From then on the Comet said it had no board, also after a restart of the Comet, and the
  PC answered neither a key nor the network: the board was not tried further.
- The live view's keyboard and mouse were tried on that Comet, over a wall of qKVM on the same
  network, with the PC at Windows' sign-in screen (letters only, each erased again; no password
  and no Enter). Keys arrived each once, also fifteen letters sent in one go, and within 20 to
  30 milliseconds (a CapsLock sent, and the PC's light seen in the Comet's answer); a key held
  when the keyboard was given back, or when the line was cut without a word, stopped repeating
  at once, and the Comet itself let go of a key when its own line was cut. Its mouse was set to
  relative on the KVM: every place sent was dropped, and steps moved the pointer (Windows sped
  a fast one up); a drag by steps lifted the lock screen. What the wall does about it is said
  under [Live view and control](#live-view-and-control). Its pictures at 2560 by 1440 came five
  to seven a second while the screen changed. Typing into a program on the desktop was not
  tried there (the PC asks for a password, which was not typed). Through another Comet, on a recent
  GLKVM firmware, in front of a PC at its desktop, it was: the page's live view opened Notepad (Win, its
  name, Enter), a click opened a tab where it was put, a line with a capital was typed, and the
  tab and Notepad were closed again; a key held when the keyboard was given back stopped at
  once. That Comet has kvmd's H.264 line as well, with its mouse set to absolute: the wall passed
  the stream on, sixty pictures a second at 2560 by 1440 with a key frame each second, and the
  page drew them.
- JetKVM support was built from the device's published source and tried on real hardware
  (on a recent firmware), with a Windows PC behind it. The picture, the status, sharing the picture
  with the device's own page (the tile said *In use elsewhere* one to four seconds after that
  page was opened, and *Show here* had the picture back on the tile a second and a half after
  the click; the page that lost it said so and did not take it back by itself) and restarting
  the JetKVM work there. Keys, Ctrl+Alt+Del, typed
  text (all 94 characters of a US keyboard, and Enter, in order), the saved actions and
  keep-awake were seen to arrive on the PC. The live view showed the JetKVM's screen at 1920
  by 1080 (28 pictures a second in the page), with its
  keys, the pointer where it was put, the mouse buttons and the wheel; that is where qKVM was
  found sending keys out of order, as the JetKVM chapter says, and fixed. Wake-on-LAN was not
  tried (no computer was saved on the device). The ATX power extension, switched on at the device
  later and wired to a test PC with Windows, was then tried through the wall and its page: a
  short press on the PC asleep (its power light off) woke it, the light said on two to nine seconds
  after the press and its screen came some seconds later, and the history has the press and the
  power coming on; a short press on the PC running, at its sign-in screen, changed nothing there,
  and one from the JetKVM's own page changed nothing either. The long
  press and reset were not pressed in that run; the maintainers have pressed both since, on their
  own JetKVM, in the Web App and in the Desktop App. The screen came back on the connection the wall held in five
  sleeps and wakes of it in a row, the picture 0.7 to 1.6 s after the key that woke it; once,
  before the rule the JetKVM chapter gives for it, the wall took such a moment for a JetKVM that
  had stopped, and a connection made while the PC was asleep sent no picture after it woke. The
  real device was one without a password, on plain HTTP: its
  HTTPS mode, a password, and following a change of either were tried against a stand-in
  only. Keys and the mouse over the JetKVM's `hidrpc` channel were tried there too: three
  alphabets sent over the live view in two milliseconds arrived in order; a key held two seconds
  repeated 47 times on the PC whether it was let go of, the live view's connection was cut, or
  qKVM closed its connection to the JetKVM with the key down; with qKVM's process killed instead,
  50 times (the JetKVM let go of it a tenth of a second after the last keep-alive, where over
  JSON-RPC it had taken some six seconds); typing 96 keys took 2.0 s (2.9 s over JSON-RPC, the same
  PC and network). With a key held, the key stopped repeating the moment the JetKVM's own page took
  the viewer. A key pressed by a connection in the second after its hand-over stayed down for the
  page's viewer (the PC repeated it until the page's own connection ended), and a letting go sent
  over that connection within that second let go of it; after about a second the JetKVM closes that
  connection. A mouse button held as the page took over, or as the connection that pressed it was
  closed, stayed down for whoever came next (seen as a drag on the PC), and qKVM's letting go at
  those moments let go of it. A JetKVM without the `hidrpc` channel (a firmware older than it) and
  typed text in a layout other than US were tried against a stand-in only; the tables of the
  layouts were made from CLDR's data and checked against it, not typed on computers set to them.
  What stays open: over `hidrpc`, a key pressed by qKVM's connection in the second after a
  hand-over is let go of only where qKVM's letting go reaches the JetKVM within that second (over
  a slower link, or from a wall too busy to answer within it, it stays down for whoever took the
  viewer, until something lets go of it); a JetKVM that answers qKVM's question on that channel
  only after two seconds, and gets its keys over JSON-RPC until then, was tried against a stand-in
  only; Ctrl,
  Shift, Alt and Win held when qKVM vanishes are let go of only once the JetKVM notices the
  connection gone, and a mouse button held then stays down until the next viewer's first move.
  Over JSON-RPC, a press the JetKVM still holds unanswered when qKVM's connection to it closes,
  and does after that, is let go of by nobody: the JetKVM does not let go of it when that
  connection closes, as it is no longer the viewer's. On either way, an action's keys go as whole
  keyboard reports, which the JetKVM never lets go of by itself: where qKVM vanishes in the few
  milliseconds a typed key is down (50 for a combination such as Ctrl+Alt+Del), that key stays
  down until the JetKVM notices the connection gone. That a connection ended with something down
  is remembered while qKVM runs, not across a restart of it, and the "nothing down" owed puts the
  pointer back where qKVM last put it. A drag in the live view begun with a click before the
  locked pointer moved, and ended by steps, puts the pointer back where the drag began once it
  is dropped (the drop itself lands where it should): the button was pressed on the mouse put at
  places, and that mouse can only let go of it at a place.
- Stock PiKVM was tried against kvmd's own test environment (`make run` in kvmd's source, kvmd
  4.226, ustreamer 6.67) on a Linux machine, with a video loopback showing a moving test
  pattern and the kernel's GPIO mockup in place of a Pi's pins. qKVM signed in, showed its
  tile, picture and status, and found it in the network search. Its keys, typed text,
  keep-awake and pointer arrived as the USB reports kvmd makes of them (read where a Pi's USB
  would take them), its power and reset buttons pulsed their pins, and its power light came
  through. On the live line its pictures came one after the other, and its H.264 as well: the
  test environment's ustreamer makes none (a Pi's comes from its hardware encoder), so
  kvmd-media was started by hand and given a stream made with ffmpeg where a Pi's ustreamer
  puts it; qKVM took it from kvmd-media's own WebSocket, about 29 pictures a second, which
  decoded. Where stock kvmd answers otherwise than GL.iNet's firmware, a stand-in in the
  tests answers the same way: it says what it is in `/api/info`, and offers no restart of
  itself and no Wake-on-LAN, which are not offered on its tile. Not supported: a kvmd with
  its sign-in switched off (it hands out no session), and moving the pointer by relative steps
  over the live line while the KVM's mouse is absolute, its default (kvmd drops such steps;
  the same on a Comet).
- A real PiKVM V4 was then tried, through a wall of qKVM, with a Windows PC behind it: the
  tile, its picture and status, the network search, the live line with its H.264, keys, typed
  text and the pointer over the live line, keep-awake switched on and off, and virtual media (an
  image uploaded, its SHA-256 the same as the file's, mounted as a CD-ROM drive, unmounted and
  deleted), each as it should be. In that run its ATX board's power and reset buttons were not
  pressed, and its power light could not be read on the test machine's board: it said off while
  the computer ran, which the tile now says (the power unknown, its wires probably not
  connected). Not tried in that run: starting the computer from an image, and its WebRTC. The
  maintainers have since pressed the power and reset buttons and started a computer from an
  image on their own PiKVM, in the Web App and in the Desktop App.
- Servers were built from what the controllers of an ASRock Rack and a Gigabyte board (both
  AMI MegaRAC) report about themselves, and tried on real boards of both makers. Signing in
  and out, the status with its temperatures and fans, and reading which power actions the
  controller offers work on both; a look at the server takes half a second to a second. On
  one of them the rest was tried as well: the locator light (a light told to blink went out
  by itself within twenty seconds, so a steady one is asked for, and stays), a restart of
  the controller (the server untouched), a request to shut down and switching on. A reset
  was accepted; whether the server restarted could not be seen from here. A power cut
  pressed seconds after that reset was accepted and not carried out, which is why qKVM now
  looks whether one was; why the controller dropped it is not yet known. The console opened
  signed in has so far only been tried on a stand-in.
- Other makes of controller show how the server is without a picture of its screen: Redfish
  has none, and each maker's remote console speaks a protocol of its own. What was tried
  against the makers' emulators and captures named above is what the wall asks of a
  controller: signing in and out, the computer, its chassis and its sensors found where that
  controller keeps them (an iDRAC lists its disk enclosures as chassis too; the computer says
  which chassis is its own, and that one is read), the temperatures and fans in either shape
  the standard has for them, the locator light in either of its two spellings, the power
  actions as the controller offers them. A capture is a still picture: a power command is
  accepted there and nothing changes, which the wall reports as it would of a real controller
  that dropped one. HPE's emulator switches at once and sushy-tools a few seconds later, and
  on both the wall was seen to wait for the change before calling a command done. Where a
  controller is OpenBMC, its screen is read from its console (`rfb_console`, `/kvm/0`): built
  from the source of OpenBMC's web server and of its VNC server, and tried against a stand-in
  that serves the protocol of VNC behind a `/kvm/0` of its own (pictures, four seats, a session
  it forgot, a console without its VNC server behind it, keys and the pointer taken only after
  its first second). OpenBMC's own romulus image, run in
  QEMU, has no console in its latest build (its manager announces none, and `/kvm/0` is "not
  found" to a signed-in request), and QEMU's model of the board has no video engine to take a
  picture with anyway: there, what was tried is that the console's address is refused without a
  session (401) and passed with the one the tile holds. Supermicro, Lenovo XCC and the others
  have not been tried at all.
- Intel AMT support was written from Intel's published WS-Management class reference and
  from reading Intel's and MeshCommander's open tools (read to learn the calls and the
  redirection handshake, not copied), tried against a stand-in built from the same reference
  and from what a real engine was seen to send, and tried on one real machine: a business PC
  with a recent Intel AMT, set up by hand in admin control mode with user consent off, with a GL.iNet
  Comet showing the same screen beside it to compare with. There, qKVM recognised it from its
  address and read its state, power state, what it is (as its BIOS says it), its control mode
  and consent setting; switched its KVM on (the access point, then the redirection listener),
  off again through the wall's own route, and on again with the page's button; showed its screen on the
  tile, enlarged and on the live line (the same 2560 by 1440 picture as the Comet's, but for
  Intel's border, which only the PC's own monitor shows); typed into it (the Windows key, a
  program's name, Enter, a line with capitals, Ctrl+A, Delete, Alt+F4) and clicked in it (the
  desktop's menu opened under the pointer), each seen on the Comet's picture; held its
  screen across the engine's three-minute sessions; and pressed every power button there,
  through the wall, with its tile looked at and without: switched it on, shut it down (Windows
  with Intel's management service), held the power button, pressed reset, each seen on the
  Comet's picture and in the engine's power state (a power cycle, which the wall has no button
  for, was sent to the engine directly); and opened its serial console with qKVM's reader, also
  with the PC started into its BIOS setup with Serial over LAN asked for (nothing that was text
  came). On that same engine the WS-Management calls behind *Start into BIOS setup* were tried:
  `AMT_BootSettingData` with `BIOSSetup` armed and then cleared, and `CIM_BootService.
  SetBootConfigRole` as a single use each time, read back both ways, with no power command sent,
  so the PC was left as it was; and a still through the new path (one short session, then closed).
  Then the release candidate's wall and page were tried on it: a still at once and a new one every
  five minutes while the tile was only shown, its age on the tile; through the live view, Notepad
  opened, typed into and closed; and a letter held down when keyboard and mouse were given back was
  let go of (its repeats counted on the Comet's picture). The engine was asked, too, whether it takes a Digest nonce it did not hand out: a made-up nonce
  of its own shape, and its own nonce with one character changed, were both refused (a fresh
  challenge, the account not locked), and one nonce it handed out was taken 400 times in a row
  with none refused, while a repeated or lower nonce count was refused as stale. So an engine
  takes only nonces it handed out, and a nonce lasts far more than the handful of requests a
  command needs under one (a power button two or three, Start into BIOS setup about nine; see
  "telling another PC apart" above). A PC in client control mode or with consent on, a
  KVM that is off in the MEBx or absent, the plain port and the network search were tried against
  the stand-in only, and so was telling another PC at the address apart (a session to the screen,
  which has a sign-in of its own on the redirection port, is opened a moment after its question
  which PC answers, to the address the answer to that question came from, and is refused where
  the engine on it signs in in another realm, before the password goes; every engine has one
  Digest realm, and a real one was not asked to show it on both ports). *Start into BIOS
  setup* sends every boot property
  the engine reported, each at its own safe value (the deprecated `SecureErase` as false
  included): a board from firmware Release 20 on, where assigning it is an error, has not been
  met. One
  machine is one: another engine's firmware may answer otherwise. `tests/test_real_amt.py`
  asks a real engine again (how it is, its screen, and a KVM's picture of the same screen to
  compare with, and its serial console for a few seconds) where one is named in the
  environment; it presses nothing.
- Proxmox support was built from Proxmox's API documentation and from what a real Proxmox VE 9.2
  answered (pve-manager 9.2.21, a throwaway one installed for the purpose, with Alpine Linux guests
  booted from their ISO and a token with exactly `VM.Audit`, `VM.Console` and `VM.PowerMgmt` on their
  pool, privilege separation on), and tried there through the wall's own driver: the list of guests,
  a guest added by its number, its state, its screen (the boot screen at 640 by 480, then its console
  at 1280 by 800), letters typed at its login prompt and taken back again, seen on its screen, its
  power buttons (start and stop seen done; a shutdown that the live system in it did not hear, which
  Proxmox's task says), a console held for hours, and twenty consoles held at once.
  `tests/test_real_proxmox.py` asks a real one again where one is named in the environment, and
  presses keys or power buttons only where that is said there too. A guest deleted and another
  made after it was tried there too (2026-10-19): Proxmox gave the new one the freed number, the
  tile said six seconds after the new one started that another virtual machine had it, before
  anybody pressed (where the deleted guest had run only seconds, so that the new one's start was
  not told from its own, at the look's minute), its power buttons, typed text and screen were
  refused with nothing sent (the new one's task log held its own creation and start only), and an
  edit with the token's secret typed took the new one. A cluster of several nodes, a guest moved between them (and another made under the
  number of one that was moved away), and a guest with the QEMU guest agent were tried against a
  stand-in only. Which virtual machine has the number is asked a moment before the command or the
  console it decides (one request before it): a guest deleted and another made with its number in
  that moment is not told apart.
- A KVM with two-factor login on is signed in to by a code that a person types
  ([A KVM that asks for a two-factor code](#a-kvm-that-asks-for-a-two-factor-code)): after a restart of
  qKVM its tile shows nothing until somebody did. This was built from PiKVM's published source
  and tried against a stand-in of it only. A GL.iNet KVM set to have each sign-in approved on its
  own screen is not supported.
- qKVM itself has been run on Windows 11 and on Linux (Debian 13 and Ubuntu 24.04, as a
  service and in a container; amd64, and arm64 in a container), with Python 3.11 to 3.14.
  macOS has no verified native-video sandbox in this candidate. Native-video paths
  fail closed there, including JetKVM's combined video/control connection; full
  macOS support is not claimed.
- The page is run by its tests in Chromium, which is what Chrome and Edge are. Most of those
  tests were run once in Firefox as well, and passed. Safari, and the browsers of phones and
  tablets, have not been tried.
- Typing and mouse control happen over the [live line](#live-view-and-control), which the
  page's enlarged view and the qKVM desktop program speak. The line was tried against the
  stand-in devices in the tests, against kvmd's own test environment, on a real JetKVM, on
  a real Comet, on a real PiKVM, on a real PC with Intel AMT and on a real Proxmox (all
  above). A JetKVM's picture on the line
  is JPEG made of decoded frames (the WebRTC library qKVM uses hands out decoded frames and
  nothing else through what it documents). A server's console takes keyboard and mouse
  where it is AMI's: typed keys were tried on a real board (an older Gigabyte); the pointer
  went out and was taken there, but its effect was not seen (the screen was a text console),
  and a board set to a relative mouse was not tried. A VNC server's keyboard and mouse over the
  line were tried against the stand-in only (the test against TigerVNC and QEMU types through
  the wall's actions); an OpenBMC console's against the stand-in only, since no real controller
  with a console was at hand.
- A GL.iNet Fingerbot paired with a Comet was tried on a real Comet with a Fingerbot on a desk:
  it lay loose, so its presses pressed nothing, and what a press does to a computer was not
  seen. Presses were sent from the wall, from the page and through the driver (half a second,
  three and eight seconds, both strengths, a second press while one ran), and straight at the
  Comet beside them. The Comet said whether one is paired only in a `fingerbot` event on its line
  for events (`{"exist": true}`), 0.2 to 2.0 seconds after a line opened (twice 4.3, beside another
  line, and it then said it again on every line open to it); answered every press with "success"
  1.9 to 2.5 seconds after it was sent, for half a second and eight alike, so its answer says the
  Fingerbot took the press, not that it is over; answered "Failed to click" to a press sent 0.3 s
  into another and took one sent a second in; and said its battery (a question of its own, 0.6 to
  0.7 s) was 101. Through the wall a short press was answered in 3.2 to 3.8 s, the long one in
  10.8 and 11.4 s, and one where the KVM was asked first in 7.6 s (twice). A Comet without a
  Fingerbot was not looked at for this: that its event says `{"exist": false}` is read from the
  size of that event in a record of an earlier look at one. How hard a real power button needs
  pressing, and what the Comet says when its Fingerbot is out of reach or its battery is empty,
  are not known; nor whether its "Failed to click" can come of a press the Fingerbot made after
  all (it was seen only for a press sent 0.3 s into another), or whether it says by itself that
  a Fingerbot was paired since (the stand-in in the tests does). The maintainers have since
  tested a Fingerbot paired with a Comet on their own devices, in the Web App and in the Desktop
  App.
- *Virtual media of a KVM* was tried on a real JetKVM, through a wall of qKVM on the same
  network: an image uploaded through the Media box (in a fraction of a second; its SHA-256 the
  same as the file's), mounted as a CD-ROM drive and then as a disk, both read-only (the disk in
  1.3 s, its USB device bound anew), each said on the tile and in the box, unmounted, and deleted,
  every step in the activity log with the image's hash. An image of 368 KB mounted as a CD-ROM
  drive was refused by its kernel (errno 525): such a one is now refused in words before the KVM
  is asked. What the machine behind it made of the drive was not looked at. A kvmd KVM's (a GL.iNet
  Comet, a PiKVM) was tried against kvmd's own test environment (its drive's code, without a USB
  port behind it): an upload, a CD-ROM drive and a USB flash drive, both read-only, unmounted,
  deleted. kvmd lists an image some two seconds after its write is answered, and a deleted one as
  long: qKVM waits for its listing (up to ten seconds), which it did not before that trial. On a
  real PiKVM V4 an image was uploaded, mounted as a CD-ROM drive, unmounted and deleted (see
  above); a computer was not started from it. An image under 600 KB is refused as a CD-ROM drive
  there as well, in words, before the KVM is asked.
- *Alerts in a browser* (Web Push) were tried with Chrome on Windows 11, through Google's push
  service: turned on in *Settings > Alerts*, and a test alert shown by the page's worker. Safari,
  Firefox, Edge and the browsers of phones were not tried; on an iPhone the wall's certificate has
  to be one it trusts.
- *Alerts to Google Chat, Matrix, Pushover and Gotify, and mail through Microsoft 365,* were built
  from what the makers publish of their services and tried against stand-ins: none was sent through
  the real services yet, nor by an application of a real Microsoft tenant. *Send test* shows what
  yours answers.
- *A JetKVM Mini* is told from a JetKVM by what it says of itself, as JetKVM's published source has it.
  No real one was tried.
- *Virtual media of a server* was built from the standard's VirtualMedia (v1.7) and the remote
  media actions AMI documents for its MegaRAC, against a stand-in that reads the image back from
  the wall over a real connection as a controller does, and tried on three real AMI boards of
  two makers (mounted and unmounted; nothing was started from an image). A newer Gigabyte board
  took the image over plain HTTP, read it from port 80, showed it in its drive and gave it back
  at the unmount; it refused every HTTPS address as of the wrong form (see
  [Virtual media](#virtual-media) for the address on port 80). An ASRock Rack board took the
  switch of its remote media and kept it off: its own settings keep it off until an image share
  of their own is set there, and qKVM cannot mount an image on it (it says so). An older
  Gigabyte board asked for the image once, for its size, and ended the mount with an error of its
  own (416) without reading it. Whether a server then starts from such an image was not tried.
- *Two walls on one computer* (one address, two ports) share a browser's sign-in, which a browser
  keeps by the address and not the port: signing in to one ends the sign-in to the other, and a
  wall over plain HTTP cannot sign in beside one over HTTPS. Use a private window or another
  browser profile for the second.
- *Start into BIOS setup* was tried on that same real Gigabyte board (AMI MegaRAC): from its
  Proxmox login prompt it was restarted and came up in its AMI BIOS setup, which was then left
  without saving, through the console's keys, and the server booted back to its login prompt. A
  board whose controller does not allow the "BiosSetup" boot override is not offered the button;
  that case was tried against the stand-in only. That board answered the change of its boot
  override with 204 after about 20 seconds, and left reads right after it unanswered for about
  a minute; so a 204 is taken as the standard means it (the change was made), only a
  controller that answers otherwise is read back before the restart, and the change, the
  restart and the clearing wait up to a minute for their answer (a look waits 20 seconds).
  Switching an off server on into its setup was not tried on the real board (its timings were
  given to the stand-in instead). Nor was a server switched on by somebody during the change: on
  the 204 path, which that board takes, its power is read once before the power command (five
  seconds at the most), and such a server is restarted where that read is answered; that board
  answered no read for a minute after the change, and then such a server is sent *On*, which it
  takes as nothing to do, and the override waits for its next boot (the stand-in takes *On* to a
  server that is on as nothing to do, as a real controller is expected to).
- *The server it was added for* (see [Servers](#servers)) was tried on that same real board for
  the case that matters there, that the right server is never refused: a tile was
  looked at, signed in to again, asked as before a button and as an edit without the password
  asks, also after a restart of the wall, and refused nothing. That board's service root says
  its controller's own number (the same as its manager's), not the computer's; OpenBMC's web
  server says one it made on its first start, which a reflash without its settings would
  change (then edit the tile and type its password). Another server at the address was tried
  against a stand-in only. Reading the service root before a sign-in adds its time (some
  seconds to a quarter of a minute on that board) to each sign-in, which is once and then when
  the controller's session has run out. The password of every sign-in goes on a connection of
  qKVM's own, on which the controller's open service root is read and its number compared
  first; so does the console's own sign-in, a moment after the computer was asked, and with
  it the console's pass, the console itself (AMI's on that same connection, OpenBMC's on one
  of its own, compared first) and the sign-out of the console's web page. A real AMI MegaRAC
  kept one TLS connection open across a read of its Redfish root and a read of its web page
  (two reads without a sign-in, 2026-11-01); its console's upgrade on a connection that
  carried a sign-in before it has not been seen on a real board yet. A controller that closes
  the connection after every answer (one that answers in HTTP/1.0 does: such an answer keeps no
  connection for another request) has each of these sent on a connection made afresh right
  after the compare, checked against its certificate, where that is pinned and no other tile
  shows it; over plain HTTP, with its certificate not checked, or with one another tile shows
  too, it gets no console, and where its number is remembered is not sent the password, and its
  tile says why (both tried against the stand-in only). The session a sign-in opens is a token
  that every later read and every button carries (the sign-out of that session too). Over plain
  HTTP, with the certificate not checked, or with one another tile shows too, it goes only on
  connections of qKVM's own, each compared as it is made and kept while the controller keeps
  it open, 30 seconds idle at the most (a NAT or a firewall may forget one that sits idle
  without a word), with a second kept ready so that a press does not wait behind a look's slow
  answer; not for a controller that closed one kept ready before it was used, which closes idle
  connections within moments: that one pays one root read for each look and press. With a
  certificate this tile alone has pinned, it goes on the HTTP library's connections, which that certificate binds to the
  controller that holds its key; a certificate its maker put on every board, where no other of
  those boards is on a tile here, cannot be told from the controller's own, and there the token
  may still reach another board of that make after a new lease (which refuses it: the sign-in
  that follows is compared). Where the controller says no number at all, its computer, asked
  under the session, is what tells, and that question carries the token. A console is opened
  on a connection of qKVM's own that waits, compared as it was made (one of those above, or
  the sign-in's), which is the console's from then on, and the sign-out of its web page, which
  runs by itself, goes on one that waits too. Where none waits (the controller closed them,
  or the tile was added a moment ago and had nothing to compare them with), each reads the
  controller's root first, the opening beside the question which server answers: on the board
  that shows its root in 12 to 20 seconds, that much more without a picture between two
  consoles. Against the stand-in with a root of 15 seconds and a console that ran out every
  20 seconds, a controller that kept idle connections as that board did had the console back
  within a third of a second each time; one that closes them after five seconds, in 15.
  Retiring a server whose console is open waits five seconds for that sign-out; where it must
  read a root slower than that, the sign-out goes on by itself while qKVM runs, and at qKVM's
  end the web session is left to run out on the controller. The computer is not
  bound to the question before the console's sign-in as a command is to its session (it is
  asked again after that sign-in, before the console is opened). Not known: whether a real
  controller still gives its computer's number while the server is off after the controller
  itself lost power (a board learns it from the server's firmware as it starts); where it does
  not, its tile goes by its controller's number meanwhile, where that is known and was compared
  before the session (so another board whose controller gave the very same number and whose
  computer gives none, or gives something that is no number, would be taken for it, as would
  another computer behind that same controller); where the controller's is not known either, every
  button is refused until the computer gives its number again, or the password is typed. A
  person's edit, or *Trust*, made in the very moment a tile takes its server's number for the
  first time is answered "changed by someone else just now", and goes through when made again.
- Carrying on after a restart with an unlock file was tried with the program itself, in the
  container both ways described above, and as a systemd service that is given the file by
  its path. Handing the file over as a systemd credential (`LoadCredential`), which is how
  systemd means it to be done and is what is recommended above, was tried on 2026-10-26 on
  Ubuntu 24.04 with systemd 255 and `DynamicUser`, and works.
- Where every browser reaches qKVM from one and the same address and no proxy says who is
  who (ports published by Docker Desktop arrive that way), the lock after wrong passwords
  applies to all of them at once.

## Development

From a clone of the source, after `pip install -e . pytest`. A copy started from
the clone keeps its settings where an installed one does; give it a folder of its own with
`--data-dir` if both are on the same computer.

```
python -m pytest                 # runs against a fake KVM, no hardware needed
ruff check . && mypy             # the other two checks every push gets (pip install ruff mypy)
python -m tests.demo             # wall with fake KVMs in every state: http://127.0.0.1:8788/
python -m tests.demo --fresh     # the same fakes, starting from the first-run setup
```

The demo's sign-in password is `DEMO_PASSWORD` in `tests/demo.py`.

Two files of tests run the page itself in a real browser, pressing what a person presses:
`tests/test_in_a_browser.py`, and `tests/test_in_a_browser_with_the_program_itself.py` for what
ends in a restart (an update, a move to HTTPS). They need Playwright and a browser for it, which
are for those tests only: nothing qKVM is installed with. Without them the files are skipped.

```
pip install playwright && python -m playwright install chromium
python -m pytest tests/test_in_a_browser.py tests/test_in_a_browser_with_the_program_itself.py
```

A test that passes alone and fails on a busy computer (GitHub's runners are slow ones) takes
something for granted about time. `tools/under_load.py` runs tests the way a busy computer does,
so that such a failure happens on purpose before it is fixed, and is seen gone after:

```
python tools/under_load.py --copies 6 --burners 12 --cores 0-7 -- tests/test_live.py   # six at once beside twelve busy processes, on eight cores
python tools/under_load.py --late 10:0 --repeat 20 -- tests/test_jetkvm.py            # every event loop held up 10 ms at every turn
```

Such a test waits for what it means instead of a moment of the clock; where the time is a limit of
the program's, it stays, and the test measures it with the program's own clock.

An update is tried on data folders the versions before it made, `tests/fixtures/data-<version>.tar`:
each made by that version, run as a person runs it, with accounts, tokens, a machine of every kind,
alert destinations, history, an export and a backup; every name and secret in them is made up for
them. They hold storage keys, so they stay with the maintainers, and their tests are skipped
without them. `tools/make_a_data_folder.py` makes one, from the source of 0.4.2 or any version after
it, and `tests/test_a_data_folder_of_the_releases_before.py` opens it with the version of today: the
accounts sign in, every kind of machine is reached with the password saved then, every secret opens
as what was typed, and the history, the activity log and the settings are what they were. A new
version's folder is made when it is out, and its number added to that test's `RELEASES` and to
what `tools/export_public.py` keeps back.

0.3.2's folder has a script and a test of its own (`tools/make_0_3_2_data.py`,
`tests/test_a_data_folder_of_0_3_2.py`), for what only it needs; with
`QKVM_RELEASED_0_3_2` naming the released 0.3.2's source, it also starts that 0.3.2 again on the
folder afterwards, as a person who goes back would.

## About

Website: https://qkvm.com · Source: https://github.com/qkvm/qkvm

© 2026 qKVM, part of [PyPV Python Platform Ventures](https://pypv.com). Free software under the
[GNU Affero General Public License, version 3](https://github.com/qkvm/qkvm/blob/main/LICENSE):
you may use, study, change and share it, and if you run a changed version for others, or pass
it on, you must offer them your source under the same licence. It comes with no warranty.
The name qKVM and its logo are not covered by that licence. qKVM is written and maintained
by its publisher alone: reports are welcome, pull requests are not taken
([CONTRIBUTING.md](https://github.com/qkvm/qkvm/blob/main/CONTRIBUTING.md) says why, and what helps).


## Advanced server settings

The saved vault is encrypted; do not edit `qkvm.json` or `qkvm.bak` as text.
The settings in the web UI continue to work normally. For custom public DNS names
and retention limits that previously required a hand edit, stop qKVM and create a
small configuration file, for example `server-settings.json`:

```json
{"allowed_hosts": ["kvm.example.com"], "history_days": 90, "history_mb": 200, "activity_mb": 100}
```

Apply it using the same OS account that runs the server and its original storage key:

```sh
qkvm --data-dir /path/to/data --vault-key-file /path/to/private/vault.key --configure-server server-settings.json
```

Then restart qKVM. Only the four fields shown above are accepted; omitted fields stay
unchanged, and `allowed_hosts` replaces the complete additional-host list. Use host
names without schemes, paths, ports or wildcards; an empty list removes the additions.
This command cannot change accounts, credentials, MFA, or permissions. It holds the
same instance lock as the server and refuses to run against an active instance.
It validates both encrypted settings copies before applying the change. This is an
OS-owner administration command, not an API for bypassing web permissions.
