package main

// Platform-neutral helpers for the Windows desktop launcher. The desktop
// binary starts the same in-process GUI server as `ctzip gui`, but opens a
// dedicated Edge/Chrome --app window and stops the server when that window's
// browser process exits. Nothing here changes archive or cryptography code.

import (
	"errors"
	"fmt"
	"net"
)

type desktopOptions struct {
	listen  string
	lang    string
	help    bool
	version bool
}

const desktopUsageText = "CTZIP " + ctzipVersion + " 桌面版\n\n" +
	"用法: CTZIP.exe [--lang zh|en] [--listen 127.0.0.1:PORT]\n\n" +
	"双击即启动本地桌面窗口。--listen 只允许回环地址；默认随机端口。\n" +
	"关闭 CTZIP 窗口即结束程序并关闭本地服务。\n\n" +
	"Usage: CTZIP.exe [--lang zh|en] [--listen 127.0.0.1:PORT]\n" +
	"Double-click to open the desktop window. Closing it exits CTZIP.\n" +
	"Command-line pack/extract operations are available in ctzip.exe."

func parseDesktopArgs(args []string) (desktopOptions, error) {
	opts := desktopOptions{listen: "127.0.0.1:0", lang: "zh"}
	p, err := parseFlags(args, map[string]flagSpec{
		"listen": {}, "lang": {}, "version": {boolean: true},
	})
	if err != nil {
		return opts, err
	}
	opts.help = p.help
	opts.version = p.bools["version"]
	if opts.help || opts.version {
		return opts, nil
	}
	if len(p.positionals) != 0 {
		return opts, usageErr("CTZIP.exe 不接受位置参数（用法: CTZIP.exe [--lang zh|en] [--listen 127.0.0.1:PORT]）")
	}
	if v, ok := p.one("listen"); ok {
		opts.listen = v
	}
	if v, ok := p.one("lang"); ok {
		if v != "zh" && v != "en" {
			return opts, usageErr("无效 --lang %q（可选 zh 或 en）", v)
		}
		opts.lang = v
	}
	return opts, nil
}

// desktopSessionURL keeps the CLI sessionURL unchanged and adds the marker
// used by the page to show desktop-specific exit copy. The #token fragment is
// still never sent in an HTTP request.
func desktopSessionURL(s *guiServer, host string) string {
	return "http://" + net.JoinHostPort(host, s.port) + "/?desktop=1#token=" + s.token
}

func desktopBrowserAppArgs(rawURL, profileDir string) []string {
	return []string{
		"--app=" + rawURL,
		"--user-data-dir=" + profileDir,
		"--window-size=1320,960",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-background-mode",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-sync",
		"--disable-default-apps",
	}
}

func desktopFallbackNoticeText() string {
	return "CTZIP 正在运行。\n\n" +
		"未能在 Microsoft Edge / Google Chrome 的独立应用窗口中打开界面，已在系统默认浏览器中打开本次会话。\n" +
		"请在浏览器中完成操作；按“确定”结束 CTZIP 并关闭本地服务。\n\n" +
		"CTZIP is running.\n\n" +
		"The UI could not be opened in a standalone Microsoft Edge / Google Chrome app window, " +
		"so this session was opened in your default browser instead.\n" +
		"Press OK to end CTZIP and stop the local service."
}

func desktopExitCode(err error) int {
	var ce *cliError
	if errors.As(err, &ce) {
		return ce.code
	}
	return exitInternal
}

func desktopErrorMessage(err error) string {
	return fmt.Sprintf("CTZIP 无法启动 / CTZIP could not start:\n\n%v", err)
}
