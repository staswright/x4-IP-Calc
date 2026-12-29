# IP Calculator for the Xteink X4 Pro

An IPv4 and IPv6 subnet calculator that runs as an Ink App on the stock XTOS Licorice firmware. Nothing to flash.
It works offline and asks for no permissions. X4 Pro only: the X3 and original X4 cannot run Ink Apps.

![The IPv4 and IPv6 screens](screenshots/overview.png)

## Install

1. Put the reader in USB mode and copy `IP Calculator 1.1.0.xtapp` to the top level of the SD card.
2. On the reader, open **All Files**, choose the **All** filter, tap the file and choose **Install**.
3. Open the side drawer and tap **Ink App**, then **IP Calculator**. If there is no Ink App row, go to
   Settings > About and tap **Model** ten times quickly.

To leave the app, touch the Home pad and choose **Leave app**. It remembers the last addresses.
Installing a newer version over an older one updates it and keeps them.

## Use

- Type an address with the keypad. The cursor moves on by itself after a full octet; `.` moves it on sooner.
  Tap any number at the top to change just that one.
- `/ -` and `/ +` change the prefix. So do the side buttons.
- **Split** lists the smaller subnets of the network. `-` and `+` change their size, swipes and the side
  buttons turn pages, and tapping a subnet opens it in the calculator.
- **Bits** shows the address in binary with the network bits boxed, plus hex values and the PTR name.

A split goes at most 16 bits deeper (65,536 subnets).

### IPv6

Tap **IPv6** at the top right; each side keeps its own address. The keypad gains A-F, `:`, `::` and **Clear**.

- After four digits the colon is added for you. `::` fills the rest with zeros.
- Tap the prefix box to type a prefix.
- **Split** starts at /32, /48 or /64 when one is in reach.
- **Bits** shows the 32 hex digits with the network part boxed, and the `ip6.arpa` PTR name.
- Large counts are shown as powers of two, such as 2^80. IPv6 has no broadcast address or wildcard mask.


## Change it

The whole app is `app/index.lua`. To test and package it:

    pip install lupa pillow cryptography
    python3 tests/test_ipcalc.py screenshots
    git clone https://github.com/omer-faruq-xteink/touch-licorice-apps
    python3 touch-licorice-apps/xtpack.py app -o "IP Calculator 1.1.0.xtapp"

Raise `version` in `app/manifest.json` for each new build and keep `app_id` the same, so it installs as an update.
1.1.0 was packaged with toolkit commit 126ae02. The packager is unofficial and uses the key of the current firmware; if a
firmware update makes installs fail, get the newest toolkit and package the app again.

## Credits

Packaged with the community toolkit [touch-licorice-apps](https://github.com/omer-faruq-xteink/touch-licorice-apps) (MIT),
whose notes on the reader's app host made this possible. This is an unofficial app, not affiliated with Xteink.
