MOIRÉ for Tails OS (Stage 4)
============================

MOIRÉ is a private messaging app over Tor onion services. On Tails it uses
Tails' own Tor through onion-grater on 127.0.0.1:951; it never starts a
second Tor process.

New in Stage 4: encrypted file transfer (paperclip in a chat), fully
encrypted 6144-character envelopes (no readable header), an instant duress
switch, Nuke closes the window, RAM-only mode, an Apps-menu entry
(moire.desktop) and a launcher for ordinary Linux desktops
(start-moire-linux.sh).

Contacts from MOIRÉ 3.x cannot talk to MOIRÉ 4 (the envelope format
changed): burn them and exchange new invitations.

Verified on real Tails OS 7, in Persistent and --ram-only mode: onion-grater
authorization on 127.0.0.1:951, the Flutter UI on OpenGLES / Impeller with
no library errors, the native Apps > Internet > MOIRÉ entry, and a fully
ephemeral RAM-only session.


0. Unpacking on Tails
---------------------

unzip is not preinstalled in Tails OS 7. Either:

  - in the Files app, right-click moire-tails-stage4.zip > Extract Here,
    then move the moire-tails subfolder to ~/Persistent/moire-tails; or
  - in a Terminal:

        cd ~/Persistent && python3 -m zipfile -e moire-tails-stage4.zip .

python3 -m zipfile does NOT keep the executable bit. After extracting this
way, restore it once:

        cd ~/Persistent/moire-tails
        chmod +x *.sh app/moire app/moire-bridge app/start-moire.sh tor/tor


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


2. One-click start (Apps menu)
------------------------------

Every start creates two shortcuts that point to this folder:

    Apps menu:   ~/.local/share/applications/moire.desktop
    Desktop:     ~/Desktop/MOIRE.desktop   (marked as trusted)

Both offer a second action, "MOIRÉ (RAM-only session)" (right-click).
Without the Dotfiles feature of the Persistent Storage these shortcuts are
lost at shutdown and come back the first time you start MOIRÉ from a
Terminal. Set MOIRE_NO_SHORTCUTS=1 to never create them.

If you unpack this folder exactly at ~/Persistent/moire-tails, you can also
install the ready-made entry once:

    cp moire.desktop ~/.local/share/applications/


3. Where your data lives: Persistent or RAM-only
------------------------------------------------

Persistent (default):   ./start-moire.sh
    Profiles and keys are stored in moire-data/ inside this folder. Keep the
    folder in ~/Persistent to keep them across restarts; anywhere else they
    are erased when Tails shuts down (the launcher tells you so).

RAM-only:               ./start-moire.sh --ram-only
    Profiles and keys live on a RAM file system ($XDG_RUNTIME_DIR) for this
    session only, even if the folder is in ~/Persistent. Nothing is written
    to the USB stick. Your contacts are gone when Tails shuts down.

Received files are never written anywhere until you press Save; the save
folder defaults to ~/Persistent (only that folder survives a restart).


4. Security settings (Settings, gear icon, with a profile open)
---------------------------------------------------------------

  Panic password   Entered at unlock, asks for confirmation, then stops
                   MOIRÉ, destroys all data and closes the window.
  Duress password  Entered at unlock, destroys all real data WITHOUT any
                   question and opens an ordinary-looking decoy profile
                   (name and up to two harmless contacts are configurable).
                   The decoy is prepared when you save the duress password
                   (this takes a few seconds), so at unlock it opens at once.
                   The duress password then unlocks that decoy.

Overwriting files does not guarantee physical erasure on flash memory.


5. Files
--------

Paperclip button in a chat: zip, pdf, png, jpg, gpx, txt or mcase, at most
10 MB. Type the path (e.g. /home/amnesia/Persistent/map.gpx). The file is
encrypted and sent in 6144-character slices that look exactly like messages.
The receiver sees it once every slice has arrived and its SHA-256 matches;
then Save writes it to the folder you choose. With paranoid cover traffic a
file moves one slice per round, so a large file can take hours.


6. Troubleshooting
------------------

"The Tor control port refused a command MOIRÉ needs"
    Run  sudo ./setup-tails-onion-grater.sh  and restart MOIRÉ.
"connect to the system Tor control port: no Tor control port reachable"
    Tor is not ready yet: wait until Tails shows it is connected to Tor.
Contacts never come online
    Tails was restarted or the folder moved: run the helper again.

7. Other Linux systems (Ubuntu, Debian, Mint)
---------------------------------------------

Use ./start-moire-linux.sh. It uses the system Tor: control port
127.0.0.1:9051 first, 127.0.0.1:951 as fallback (enable the control port:
see the top of the script), and falls back to the bundled Tor (tor/tor) when
no control port answers. --ram-only works there too.

start-moire.sh outside Tails runs the bundled Tor, chained through
127.0.0.1:9050 when available. MOIRE_TOR_MODE=system forces the system-Tor
mode: MOIRÉ then tries 127.0.0.1:951 and 127.0.0.1:9051. Set
MOIRE_TOR_CONTROL_ADDR=<ip>:<port>[,<ip>:<port>...] to choose the control
ports, tried in that order.
