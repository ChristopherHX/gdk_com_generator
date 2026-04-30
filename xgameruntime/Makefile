all: xgameruntime.dll
xgameruntime.dll: main.c exports.def
	winegcc --target x86_64-windows -shared main.c exports.def -o $@
 