MOIRÉ for Tails OS
==================

MOIRÉ is a private messenger over Tor onion services. On Tails it uses
Tails' own Tor; it never starts a second Tor process.


1. First start in a Tails session
---------------------------------

Tails only lets applications talk to its Tor through "onion-grater", which
must be told once per session that MOIRÉ may create its onion services.
This needs the administration password, so set one in the Tails Welcome
Screen ("Additional Settings" > "Administration Password").

Then, in a Terminal opened in this folder:

    sudo ./setup-tails-onion-grater.sh
    ./start-moire.sh

(If you start MOIRÉ without running the helper, start-moire.sh offers to
run it for you and asks for the administration password.)

The helper writes /etc/onion-grater.d/moire.yml, allowing only this copy of
app/moire-bridge (matched by its path), run by your user, to use: ADD_ONION /
DEL_ONION for its own onion services, and the Tor status queries it needs
(version, bootstrap and circuit status, network liveness, SOCKS address).
onion-grater (127.0.0.1:951) reads it at the next connection; nothing is
restarted and the firewall is not changed. The profile is in RAM and
disappears when Tails shuts down: run the helper again after every restart.
If you move this folder, run it again too. To undo it:
sudo ./setup-tails-onion-grater.sh --remove. To only see the profile:
./setup-tails-onion-grater.sh --print


2. One-click start
------------------

Every start creates two shortcuts that point to this folder:

    Apps menu:   ~/.local/share/applications/moire.desktop
    Desktop:     ~/Desktop/MOIRE.desktop   (marked as trusted)

Without the Dotfiles feature of the Persistent Storage these shortcuts are
lost at shutdown and come back the first time you start MOIRÉ from a
Terminal. Set MOIRE_NO_SHORTCUTS=1 to never create them.


3. Where your data lives
------------------------

Profiles and keys are stored in moire-data/ inside this folder. Keep the
folder in ~/Persistent to keep them across restarts; anywhere else they are
erased when Tails shuts down.


4. Security settings (Settings, gear icon, with a profile open)
---------------------------------------------------------------

  Panic password   Entered at unlock, asks for confirmation, then stops
                   MOIRÉ and destroys all data.
  Duress password  Entered at unlock, destroys all real data WITHOUT any
                   question and opens an ordinary-looking decoy profile
                   (name and up to two harmless contacts are configurable).
                   The duress password then unlocks that decoy.

Overwriting files does not guarantee physical erasure on flash memory.


5. Troubleshooting
------------------

"The Tor control port refused a command MOIRÉ needs"
    Run  sudo ./setup-tails-onion-grater.sh  and restart MOIRÉ.
"connect to the system Tor control port: no Tor control port reachable"
    Tor is not ready yet: wait until Tails shows it is connected to Tor.
Contacts never come online
    Tails was restarted or the folder moved: run the helper again.

Outside Tails this package runs its bundled Tor (tor/tor), chained through
127.0.0.1:9050 when available. MOIRE_TOR_MODE=system forces the system-Tor
mode on other systems: MOIRÉ then tries 127.0.0.1:951 and 127.0.0.1:9051;
set MOIRE_TOR_CONTROL_ADDR=<ip>:<port> to use another control port.
