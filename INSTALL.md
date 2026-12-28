# Install PIDboss

PIDboss has two parts, and you need both:

- **The server** keeps the alerts and shows them in a web page, the portal. You need one.
- **The sensor** watches a Windows PC and reports to the server. Each PC you want to watch
  gets one.

Both can run on the same PC. That is the easiest way to try it.

> **This is an alpha.** Try it on a PC you can afford to have trouble with. It does not replace
> your antivirus: leave that on. Expect false alarms.

## Which file do I need?

Get them from the [releases page](https://github.com/karuppan-sec/pidboss/releases).

| File | For |
|---|---|
| `PIDboss-Setup-….exe` | The sensor. For each PC you want to watch, with 64-bit Windows 10 or 11 |
| `pidboss-server-…-windows-x64.zip` | The server, on a Windows PC |
| `pidboss-server-…-linux-x64.tar.gz` | The server, on Linux: Ubuntu 24.04, Debian 13 or newer |
| `SHA256SUMS.txt` | To check that your download is complete and unchanged |

## Windows will warn you

The files are not signed, because a certificate for that costs money every year. So Windows says
"Windows protected your PC" and calls the publisher unknown. That is a fair warning: a program that
watches a whole PC needs your trust. Before you go on, compare the file with the line in
`SHA256SUMS.txt`:

```powershell
Get-FileHash .\PIDboss-Setup-0.1.0-alpha.1.exe
```

If the long number is the same, choose **More info**, then **Run anyway**. You can also
[build everything yourself](README.md#build-it-yourself).

During the installation, Defender may ask whether it can send a rule file to Microsoft. The rules quote
attack commands, which looks interesting to it. Send it or dismiss that, as you like: the setup goes on
either way.

Do not switch off your antivirus or Smart App Control for PIDboss. If one of them blocks it, leave it
blocked and [tell us](https://github.com/karuppan-sec/pidboss/issues).

## 1. Start the server

### On Windows, for this PC only

1. Unpack the zip into a folder of your own, for example `C:\Users\you\pidboss-server`. This takes a
   minute, because it holds thousands of small rule files.
2. Open PowerShell in that folder and start the server:

   ```powershell
   .\edr-server.exe --data data --agents 127.0.0.1:8420 --portal 127.0.0.1:8421 --rules .
   ```

   Keep the window open: the server runs as long as it does. While it is closed, the sensor keeps
   watching and sends its alerts later, up to 10,000 of them.
3. Open <http://127.0.0.1:8421> in your browser. It asks for a setup code. That is in the file
   `data\setup-code`:

   ```powershell
   Get-Content data\setup-code
   ```

4. Choose a password.

### On Linux, for several PCs

The portal opens only on the server itself or on a [Tailscale](https://tailscale.com) address, because
its pages are not encrypted by themselves. So give the server and the PCs a Tailscale address, and put
the server's in place of `100.64.0.1`.

```sh
mkdir -p ~/edr-server/collection
tar -xzf pidboss-server-*-linux-x64.tar.gz --strip-components=1 -C ~/edr-server
cd ~/edr-server && mv rules rules-trial collection/
./edr-server --data data --agents 100.64.0.1:8420 --portal 100.64.0.1:8421 --rules collection
```

Open `http://100.64.0.1:8421`. The setup code is in `~/edr-server/data/setup-code`.

To let it start by itself, stop it with Ctrl+C and set up a service:

```sh
mkdir -p ~/.config/systemd/user
sed 's/ADDRESS/100.64.0.1/g' ~/edr-server/edr-server.service > ~/.config/systemd/user/edr-server.service
systemctl --user enable --now edr-server
sudo loginctl enable-linger $USER
```

If a firewall runs on the server, open ports 8420 and 8421 for Tailscale only.

## 2. Install the sensor

Do this on each PC you want to watch.

1. In the portal, choose **Machines**, then **Add a machine**, and copy the code. It works once, for
   one hour.
2. Start `PIDboss-Setup-….exe`. Windows asks for an administrator.
3. Paste the code and press Enter.

The setup then checks that the sensor sees everything on this PC, joins the server and installs two small
services. In our test this took three minutes, because the antivirus reads all rules first. If the check fails,
nothing is installed. Please report that, since Windows versions differ.

After that the PC appears in the portal under Machines. PIDboss starts with Windows and needs no open
window. It changes nothing on the PC by itself and sends nothing to us: alerts go to your own
server only.

For many PCs, this asks nothing. Each needs a code of its own. Run it in a terminal that is open as
administrator:

```powershell
.\PIDboss-Setup-0.1.0-alpha.1.exe --code <code>
```

## Update

1. Update the server first: stop it, replace its files but keep the `data` folder, and start it again.
2. In the portal, open **Machines** and choose **Allow stopping** for the PC. That lasts 15 minutes.
3. Start the new setup on that PC and choose **Update it**.

## Remove

1. In the portal, open **Machines** and choose **Allow stopping** for the PC. Without this, PIDboss
   restarts itself, even against an administrator. That is on purpose.
2. Start the setup and choose **Remove it**.
3. Logs, quarantined files and the key for the server stay in `C:\ProgramData\edr`. Delete that folder
   if you do not need them.

Remove the sensors before the server. If the server is already gone, start Windows in safe mode and
run this as administrator:

```powershell
& "C:\Program Files\edr\edr.exe" uninstall
```

## If something goes wrong

| You see | Do this |
|---|---|
| "this is not a complete code from the portal" | Copy the whole code again. It is several hundred characters long |
| "the server could not be joined" | Is the server running? Can this PC reach it? A code works once and for one hour: make a new one |
| "PIDboss does not let itself be stopped here" | Choose **Allow stopping** in the portal, then try again within 15 minutes |
| The PC does not appear in the portal | Look into `C:\ProgramData\edr\service.log`, as administrator |
| Many alerts about a program you know | Open one of them and make an exception, or switch the rule to watch only |

What PIDboss cannot do is listed under [Known limits](https://github.com/karuppan-sec/pidboss#known-limits).
