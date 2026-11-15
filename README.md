# MOIRÉ

MOIRÉ este un client Flutter desktop cu un motor Cwtch Go nativ, un bridge IPC
local și un strat de privacy pentru căile portabile și transportul HTTP SOCKS.

## Structură

- `ui/` — interfața Flutter desktop și clientul JSON-lines pentru bridge.
- `privacy/` — căi portabile, configurarea unui proces Tor sau a unui SOCKS
  existent și transport HTTP exclusiv prin SOCKS.
- `cwtch/` — adaptor Go către API-ul oficial Cwtch și stocarea sa SQLCipher.
- `bridge/` — protocolul IPC pe stdin/stdout dintre Flutter și Go.
- `cmd/moire-bridge/` — executabilul Go lansat de interfața Flutter.
- `tests/` — teste de privacy, persistență criptată și protocol bridge.

## Motor Cwtch și profiluri criptate

Motorul folosește modulul oficial `cwtch.im/cwtch v0.32.1`, publicat la
`git.openprivacy.ca/cwtch.im/cwtch`, commit
`e71ce04fef4106661a6058912abb3d7f6d13467f`. Adaptorul din `cwtch/` folosește
API-ul Go al aplicației Cwtch și driverul SQLCipher oficial; nu folosește
legătura C arhivată `libcwtch-go`.

Profilele sunt create și deblocate prin funcțiile native Cwtch. Bazele de date
criptate și sărurile profilurilor rămân în `data/profiles/` lângă executabil.
Parola profilului nu este salvată de MOIRÉ. Setările globale Cwtch sunt scrise
în aceeași rădăcină portabilă. Pierderea parolei înseamnă pierderea accesului la
profil.

Directorul de date implicit este `data/` lângă executabilul bridge-ului. Poate
fi suprascris cu `MOIRE_DATA_DIR`; o valoare relativă, precum
`MOIRE_DATA_DIR=./data-test2`, este rezolvată tot relativ la executabil.
Interfața folosește aceeași configurare pentru setările Tor locale, iar
variabila de mediu este moștenită de procesul bridge.

După deschiderea unui profil, interfața afișează adresa publică `.onion`, permite
adăugarea și aprobarea contactelor și oferă chat 1-la-1. Istoricul și stările
conversațiilor sunt citite și scrise prin API-urile Cwtch în stocarea SQLCipher.

Editorul de mesaje are stare locală proprie, iar contactele și mesajele sunt
actualizate prin notificatoare separate; răspunsurile identice nu reconstruiesc
listele. Mesajele trimise sunt recitite din istoricul Cwtch după confirmarea
trimiterii, astfel încât stocarea și autorul lor rămân gestionate de Cwtch.
Ecranul chatului afișează un Safety Number numeric care trebuie comparat printr-un
canal independent. Pentru mesajele noi se poate selecta expirare după 30 de
secunde sau 5 minute; mesajele sunt șterse din istoricul SQLCipher când expiră
cât timp profilul este deschis și la următoarea deschidere a profilului.

## Protocol MOIRÉ și limite de securitate

Înainte de transportul Cwtch, mesajele MOIRÉ sunt criptate hibrid cu ML-KEM-768,
X25519 și AES-256-GCM și încapsulate în envelope JSON de exact 2048 bytes.
Cheile private și conținutul pentru afișare sunt stocate ca atribute de profil
în SQLCipher; corpul mesajului Cwtch rămâne envelope-ul criptat pentru
retransmitere. Schimbul cheii publice folosește atributele de profil Cwtch și
fixează cheia primită prima dată. Acesta nu înlocuiește verificarea independentă
a identității contactului: acceptarea primei chei este de tip TOFU.
Dacă utilizatorul trimite înainte să sosească răspunsul cheii, bridge-ul
retrimite cererea Cwtch și așteaptă până la 15 secunde; în lipsa răspunsului,
trimiterea eșuează explicit cu un timeout.
Safety Number-ul este un ajutor de comparație derivat din cheile publice, nu o
semnătură sau o certificare. MOIRÉ nu implementează încă Double Ratchet/Key Mesh
și nu revendică forward secrecy; nici codul de invitație de unică folosință sau
Burn Identity per contact nu sunt disponibile. Cheia hibridă este în prezent
specifică profilului, nu fiecărui contact.

Opțiunea „Mod Paranoic Cover Traffic” trimite pachete chaff către contactele
online la intervale cu jitter de 5–10 secunde și afișează statistici. Acesta
este trafic direct peer-to-peer peste Cwtch/Tor, nu un protocol Vuvuzela cu
mixing și protecție împotriva analizei globale a traficului. API-ul Cwtch
disponibil livrează evenimente după procesarea mesajului; bridge-ul filtrează
chaff-ul înainte de Flutter și cere ștergerea mesajului din istoricul Cwtch,
deci filtrarea nu are loc înainte de orice persistență.

Modul de panică acceptă o parolă separată de parolele profilurilor și cere o
confirmare distinctă înainte de ștergerea directorului de date. Suprascrierea
fișierelor înainte de ștergere este best-effort și nu garantează ștergerea
forensică pe SSD-uri, sisteme de fișiere jurnalizate, snapshot-uri sau backup-uri.
Go nu oferă aici o garanție de zeroizare a cheilor din RAM.

Versiunea Cwtch integrată nu expune aici un API de cutie poștală offline pentru
stocare opacă. API-ul de server disponibil este cel pentru serverele de grup.
Aplicația nu gestionează încă sub-profile izolate per contact sau funcția
„Burn Identity”; aceste funcții nu sunt simulate prin ștergerea selectivă a
fișierelor SQLCipher din UI.

Threat model-ul și limitele de securitate sunt descrise în
[specifications/threat-model.md](specifications/threat-model.md).
`build_linux.sh` compilează interfața Flutter și bridge-ul Go și plasează
`moire-bridge` lângă executabilul `moire` în bundle-ul Linux. Interfața
rezolvă symlink-ul executabilului înainte să localizeze bridge-ul și directorul
de date, astfel încât lansarea prin `/usr/local/bin/moire` folosește bundle-ul
real. Rulează scriptul din orice director:

```bash
/path/to/moire/build_linux.sh
```

`package_tails.sh` construiește un pachet Linux portabil cu binarul Flutter,
bridge-ul Go, Tor și bibliotecile dinamice rezolvate. Rulează scriptul pe un
mediu Linux compatibil cu versiunea Tails țintă și cu Tor instalat (sau setează
`TOR_BINARY`); pachetul pornește prin `start-moire.sh` și folosește SOCKS5
`127.0.0.1:9050`. Nu include glibc și nu garantează compatibilitatea cu orice
versiune Tails.

## Tor și fail-closed

Motorul folosește ACN-ul Tor nativ Cwtch cu `tor.exe` sau `tor`; Tor este
configurat doar pentru trafic onion, cu SOCKS și control port legate local.
Cwtch nu folosește listenerul SOCKS generic ca substitut pentru ACN și nu are
fallback direct. Opțional, setarea SOCKS5 externă (de exemplu
`127.0.0.1:9050` în Tails) este folosită de procesul Tor gestionat de Cwtch ca
proxy upstream; adresa și portul de control onion ale ACN-ului rămân gestionate
de Cwtch.
Helperul HTTP SOCKS din `privacy/` este separat și nu constrânge singur alte
componente de rețea.

Bridge-ul Flutter/Go folosește JSON-lines asincron pe stdin/stdout-ul procesului copil;
nu deschide un server TCP local. Evenimentele Cwtch de mesaj și stare peer sunt
transmise asincron pe același flux.

## Unelte Windows

Go a fost instalat anterior cu `winget`. Flutter stable și Tor Expert Bundle
Windows x86-64 au fost instalate în:

- Flutter: `%USERPROFILE%\dev\flutter\bin`
- Tor: `%USERPROFILE%\dev\tor\tor`

Ambele directoare sunt adăugate la PATH-ul utilizatorului. Tor Expert Bundle
16.0.1 a fost verificat prin semnătura OpenPGP, cu amprenta cheii primare
`EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`, înainte de extragere.

Pentru ca procesele deja pornite să vadă PATH-ul nou, repornește terminalul sau
VS Code. `flutter doctor` a confirmat Flutter 3.50.0; pentru compilarea
desktopului Windows mai trebuie instalat Visual Studio cu workload-ul
„Desktop development with C++”. SQLCipher folosește CGO, deci este necesar și
un compilator C compatibil MinGW-w64/GCC, cu `CGO_ENABLED=1`.

Build-ul UI și bridge-ului este documentat în [bridge/README.md](bridge/README.md).
Ambele executabile trebuie să fie în același director pentru ca Flutter să
pornească bridge-ul. `data/` este creat lângă executabilul Go.

## Validare și Application Control

Testele Go se rulează cu:

```powershell
go test ./...
```

În această sesiune Windows Application Control a blocat `compile.exe` din Go,
deci suita Go nu a putut fi executată. Nu dezactiva politica și nu adăuga o
excludere largă pentru folderul proiectului. Verifică Windows Security >
Protection history pentru evenimentul exact. Dacă dispozitivul este administrat,
trimite administratorului calea și hash-ul executabilului blocat și cere o
regulă de allowlist îngustă, bazată pe semnătura publisherului sau pe hash,
pentru toolchain-ul de dezvoltare aprobat. Pe un dispozitiv propriu,
administratorul poate testa o politică WDAC suplimentară în Audit Mode și apoi
poate distribui o politică semnată, limitată la fișierele aprobate. Nu opri
enforcement-ul WDAC/Smart App Control și nu confunda aceste politici cu
Microsoft Defender Antivirus exclusions.

`flutter doctor` a indicat și lipsa Android SDK-ului; acesta nu este necesar
pentru build-ul Windows.
