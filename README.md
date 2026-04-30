A quick and dirty com wrapper generator

- Needs a custom xgameruntime.dll in the wineprefix (aka ~/.wine) system32
    - `WINEDLLOVERRIDES=xgameruntime=n` might be needed
- Needs GetComInfo.exe in cwd
- Needs wine in path
- Needs the gdk sdk include as inputs
