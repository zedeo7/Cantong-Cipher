//go:build windows && ctzip_desktop

package main

// CTZIP's native Windows desktop front end. It uses Walk (Win32 common
// controls) directly in this executable: no browser, WebView2, local HTTP
// server or temporary browser profile is involved. Every operation calls the
// existing run() entry point in-process with typed argv built by native_logic.go.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

func main() { os.Exit(runNativeProcess(os.Args[1:])) }

func runNativeProcess(args []string) int {
	opts, err := parseNativeArgs(args)
	if err != nil {
		walk.MsgBox(nil, "CTZIP", err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
		return nativeExitCode(err)
	}
	if opts.help {
		walk.MsgBox(nil, "CTZIP", nativeUsageText, walk.MsgBoxOK|walk.MsgBoxIconInformation)
		return exitOK
	}
	if opts.version {
		walk.MsgBox(nil, "CTZIP", "CTZIP "+ctzipVersion, walk.MsgBoxOK|walk.MsgBoxIconInformation)
		return exitOK
	}
	if err := runNativeUI(opts.lang); err != nil {
		walk.MsgBox(nil, "CTZIP", "CTZIP 无法启动 / CTZIP could not start:\n\n"+err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
		return exitInternal
	}
	return exitOK
}

type nativeBinding struct {
	key string
	set func(string) error
}

type nativeStatus struct {
	kind     string
	code     int
	out      string
	ctkey    string
	detail   string
	errorKey string
	infoKey  string
}

type nativeUI struct {
	mw   *walk.MainWindow
	tabs *walk.TabWidget
	lang string
	text map[string]string

	bindings []nativeBinding
	busy     bool
	status   nativeStatus

	statusLabel   *walk.Label
	resultBox     *walk.TextEdit
	progress      *walk.ProgressBar
	footerVersion *walk.Label

	packSrcEdit     *walk.LineEdit
	packRecipients  *walk.TextEdit
	packOutEdit     *walk.LineEdit
	packProfile     *walk.ComboBox
	extractArchive  *walk.LineEdit
	extractOut      *walk.LineEdit
	extractVault    *walk.LineEdit
	extractPass     *walk.LineEdit
	extractPassword *walk.LineEdit
	extractMax      *walk.LineEdit

	bridgeType       *walk.ComboBox
	bridgeDir        *walk.LineEdit
	bridgeCtar       *walk.LineEdit
	bridgeRecipients *walk.TextEdit
	bridgeVault      *walk.LineEdit
	bridgePass       *walk.LineEdit
	bridgeOut        *walk.LineEdit
	bridgeDirRow     *walk.Composite
	bridgeCtarRow    *walk.Composite
	bridgeVaultRow   *walk.Composite
	bridgePassRow    *walk.Composite

	keyCtkey    *walk.LineEdit
	keyPortable *walk.LineEdit
	keyVault    *walk.LineEdit
	keyPass     *walk.LineEdit
	keyEdit     *walk.LineEdit
	keyState    nativeKeyState
	keyCopy     *walk.PushButton

	lensArchive    *walk.LineEdit
	lensVault      *walk.LineEdit
	lensPassphrase *walk.LineEdit
	lensMode       *walk.ComboBox
	lensQuery      *walk.LineEdit
	lensPath       *walk.LineEdit
	lensMaxHits    *walk.LineEdit
	lensRegex      *walk.CheckBox
	lensCase       *walk.CheckBox
	lensResult     *walk.TextEdit

	busyButtons []*walk.PushButton
}

func (u *nativeUI) tr(key string) string { return u.text[key] }

func (u *nativeUI) bind(key string, set func(string) error) {
	u.bindings = append(u.bindings, nativeBinding{key: key, set: set})
}

func (u *nativeUI) infoBox(key string, te **walk.TextEdit, height int) Widget {
	u.bind(key, func(s string) error { return (*te).SetText(s) })
	return TextEdit{
		AssignTo: te, Text: u.tr(key), ReadOnly: true, VScroll: true,
		MinSize: Size{Height: height}, MaxSize: Size{Height: height},
	}
}

func (u *nativeUI) pathRow(key string, label **walk.Label, edit **walk.LineEdit, btn **walk.PushButton, onBrowse walk.EventHandler) Widget {
	u.bind(key, func(s string) error { return (*label).SetText(s) })
	u.bind("common.browse", func(s string) error { return (*btn).SetText(s) })
	return Composite{
		Layout: VBox{MarginsZero: true, Spacing: 2},
		Children: []Widget{
			Label{AssignTo: label, Text: u.tr(key)},
			Composite{
				Layout: HBox{MarginsZero: true, Spacing: 6},
				Children: []Widget{
					LineEdit{AssignTo: edit, StretchFactor: 1},
					PushButton{AssignTo: btn, Text: u.tr("common.browse"), MinSize: Size{Width: 92, Height: 28}, MaxSize: Size{Width: 92}, OnClicked: onBrowse},
				},
			},
		},
	}
}

func (u *nativeUI) textRow(key string, label **walk.Label, edit **walk.LineEdit) Widget {
	u.bind(key, func(s string) error { return (*label).SetText(s) })
	return Composite{
		Layout: VBox{MarginsZero: true, Spacing: 2},
		Children: []Widget{
			Label{AssignTo: label, Text: u.tr(key)},
			LineEdit{AssignTo: edit},
		},
	}
}

func (u *nativeUI) bindButton(key string, b *walk.PushButton, disableWhileBusy bool) {
	u.bind(key, b.SetText)
	if disableWhileBusy {
		u.busyButtons = append(u.busyButtons, b)
	}
}

func runNativeUI(initialLang string) error {
	if initialLang != "en" {
		initialLang = "zh"
	}
	u := &nativeUI{lang: initialLang, text: nativeStrings(initialLang)}

	var (
		mw                                                                                    *walk.MainWindow
		tabs                                                                                  *walk.TabWidget
		packIntro, extractIntro, extractHelp, bridgeWarning, bridgeHint, keyIntro, resultBox  *walk.TextEdit
		packSrcLabel, packRecipLabel, packOutLabel, packProfileLabel                          *walk.Label
		packSrcBrowse, packOutBrowse, packAddKeys, packCreate, packClear                      *walk.PushButton
		extractArchiveLabel, extractOutLabel, extractVaultLabel, extractPassLabel             *walk.Label
		extractPasswordLabel, extractMaxLabel                                                 *walk.Label
		extractArchiveBrowse, extractOutBrowse, extractVaultBrowse, extractPassBrowse         *walk.PushButton
		extractPasswordBrowse, extractRun, extractClear                                       *walk.PushButton
		bridgeTypeLabel, bridgeDirLabel, bridgeCtarLabel, bridgeRecipLabel                    *walk.Label
		bridgeVaultLabel, bridgePassLabel, bridgeOutLabel                                     *walk.Label
		bridgeDirBrowse, bridgeCtarBrowse, bridgeAddKeys, bridgeVaultBrowse, bridgePassBrowse *walk.PushButton
		bridgeOutBrowse, bridgeExport, bridgeClear                                            *walk.PushButton
		keyCtkeyLabel, keyPortableLabel, keyVaultLabel, keyPassLabel, keyValueLabel           *walk.Label
		keyCtkeyBrowse, keyPortableBrowse, keyVaultBrowse, keyPassBrowse                      *walk.PushButton
		keyVerify, keyReveal, keyCopy, keyClear                                               *walk.PushButton
		lensArchiveLabel, lensVaultLabel, lensPassLabel, lensModeLabel, lensQueryLabel        *walk.Label
		lensPathLabel, lensMaxHitsLabel                                                       *walk.Label
		lensArchiveBrowse, lensVaultBrowse, lensPassBrowse, lensRun, lensClear                *walk.PushButton
		lensIntro, lensHelp                                                                   *walk.TextEdit
		langZh, langEn                                                                        *walk.PushButton
		statusLabel, footerNative, footerPortable, footerVersion                              *walk.Label
		progress                                                                              *walk.ProgressBar
	)

	if err := (MainWindow{
		AssignTo: &mw,
		Title:    u.tr("app.title"),
		Size:     Size{Width: 1060, Height: 900},
		MinSize:  Size{Width: 940, Height: 820},
		Layout:   VBox{Margins: Margins{Left: 12, Top: 10, Right: 12, Bottom: 10}, Spacing: 6, Alignment: AlignHNearVNear},
		Children: []Widget{
			Composite{
				Layout: HBox{MarginsZero: true, Spacing: 6},
				Children: []Widget{
					Label{Text: "CTZIP", Font: Font{Family: "Segoe UI", PointSize: 16, Bold: true}, StretchFactor: 1},
					HSpacer{},
					PushButton{AssignTo: &langZh, Text: "中文", MinSize: Size{Width: 68, Height: 28}, MaxSize: Size{Width: 68}, OnClicked: func() { u.applyLanguage("zh") }},
					PushButton{AssignTo: &langEn, Text: "English", MinSize: Size{Width: 76, Height: 28}, MaxSize: Size{Width: 76}, OnClicked: func() { u.applyLanguage("en") }},
				},
			},
			TabWidget{
				AssignTo:      &tabs,
				StretchFactor: 1,
				Pages: []TabPage{
					{
						Title:  nativeEscapeMenuText(u.tr("tab.pack")),
						Layout: VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
						Children: []Widget{
							u.infoBox("pack.intro", &packIntro, 40),
							u.pathRow("pack.src.label", &packSrcLabel, &u.packSrcEdit, &packSrcBrowse, func() { u.browseDir("dlg.pack.src", u.packSrcEdit) }),
							Label{AssignTo: &packRecipLabel, Text: u.tr("pack.recipients.label")},
							TextEdit{AssignTo: &u.packRecipients, VScroll: true, MinSize: Size{Height: 70}, StretchFactor: 1},
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 6},
								Children: []Widget{
									PushButton{AssignTo: &packAddKeys, Text: u.tr("common.addKeys"), MinSize: Size{Width: 160, Height: 28}, MaxSize: Size{Width: 160}, OnClicked: func() { u.addPublicKeys(u.packRecipients) }},
									HSpacer{},
								},
							},
							u.pathRow("pack.out.label", &packOutLabel, &u.packOutEdit, &packOutBrowse, func() { u.browseSave("dlg.pack.save", "ctar", "archive.ctar", u.packOutEdit) }),
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 6},
								Children: []Widget{
									Label{AssignTo: &packProfileLabel, Text: u.tr("pack.profile.label")},
									ComboBox{AssignTo: &u.packProfile, Model: []string{u.tr("pack.profile.fast"), u.tr("pack.profile.balanced"), u.tr("pack.profile.max")}, CurrentIndex: 1, MinSize: Size{Width: 330}},
								},
							},
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 8},
								Children: []Widget{
									PushButton{AssignTo: &packCreate, Text: u.tr("pack.create"), MinSize: Size{Width: 160, Height: 30}, MaxSize: Size{Width: 160}, OnClicked: u.onPackCreate},
									PushButton{AssignTo: &packClear, Text: u.tr("common.clear"), MinSize: Size{Width: 92, Height: 30}, MaxSize: Size{Width: 92}, OnClicked: u.clearPack},
									HSpacer{},
								},
							},
						},
					},
					{
						Title:  nativeEscapeMenuText(u.tr("tab.extract")),
						Layout: VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
						Children: []Widget{
							u.infoBox("extract.intro", &extractIntro, 40),
							u.infoBox("extract.help", &extractHelp, 56),
							u.pathRow("extract.archive.label", &extractArchiveLabel, &u.extractArchive, &extractArchiveBrowse, func() { u.browseOpen("dlg.extract.archive", "archive", u.extractArchive) }),
							u.pathRow("extract.out.label", &extractOutLabel, &u.extractOut, &extractOutBrowse, func() { u.browseNewOutputDir(u.extractOut) }),
							u.pathRow("extract.vault.label", &extractVaultLabel, &u.extractVault, &extractVaultBrowse, func() { u.browseOpen("dlg.vault", "all", u.extractVault) }),
							u.pathRow("extract.passphrase.label", &extractPassLabel, &u.extractPass, &extractPassBrowse, func() { u.browseOpen("dlg.passphrase", "all", u.extractPass) }),
							u.pathRow("extract.password.label", &extractPasswordLabel, &u.extractPassword, &extractPasswordBrowse, func() { u.browseOpen("dlg.password", "all", u.extractPassword) }),
							u.textRow("extract.max.label", &extractMaxLabel, &u.extractMax),
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 8},
								Children: []Widget{
									PushButton{AssignTo: &extractRun, Text: u.tr("extract.run"), MinSize: Size{Width: 160, Height: 30}, MaxSize: Size{Width: 160}, OnClicked: u.onExtractRun},
									PushButton{AssignTo: &extractClear, Text: u.tr("common.clear"), MinSize: Size{Width: 92, Height: 30}, MaxSize: Size{Width: 92}, OnClicked: u.clearExtract},
									HSpacer{},
								},
							},
						},
					},
					{
						Title:  nativeEscapeMenuText(u.tr("tab.bridge")),
						Layout: VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
						Children: []Widget{
							u.infoBox("bridge.warning", &bridgeWarning, 66),
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 6},
								Children: []Widget{
									Label{AssignTo: &bridgeTypeLabel, Text: u.tr("bridge.type.label")},
									ComboBox{AssignTo: &u.bridgeType, Model: []string{u.tr("bridge.type.dir"), u.tr("bridge.type.ctar")}, CurrentIndex: 0, MinSize: Size{Width: 340}},
								},
							},
							Composite{
								AssignTo: &u.bridgeDirRow,
								Layout:   VBox{MarginsZero: true, Spacing: 0},
								Children: []Widget{
									u.pathRow("bridge.dir.label", &bridgeDirLabel, &u.bridgeDir, &bridgeDirBrowse, func() { u.browseDir("dlg.bridge.dir", u.bridgeDir) }),
								},
							},
							Composite{
								AssignTo: &u.bridgeCtarRow,
								Layout:   VBox{MarginsZero: true, Spacing: 0},
								Children: []Widget{
									u.pathRow("bridge.ctar.label", &bridgeCtarLabel, &u.bridgeCtar, &bridgeCtarBrowse, func() { u.browseOpen("dlg.bridge.ctar", "ctar", u.bridgeCtar) }),
								},
							},
							Label{AssignTo: &bridgeRecipLabel, Text: u.tr("bridge.recipients.label")},
							TextEdit{AssignTo: &u.bridgeRecipients, VScroll: true, MinSize: Size{Height: 58}, StretchFactor: 1},
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 6},
								Children: []Widget{
									PushButton{AssignTo: &bridgeAddKeys, Text: u.tr("common.addKeys"), MinSize: Size{Width: 160, Height: 28}, MaxSize: Size{Width: 160}, OnClicked: func() { u.addPublicKeys(u.bridgeRecipients) }},
									HSpacer{},
								},
							},
							Composite{
								AssignTo: &u.bridgeVaultRow,
								Layout:   VBox{MarginsZero: true, Spacing: 0},
								Children: []Widget{
									u.pathRow("bridge.vault.label", &bridgeVaultLabel, &u.bridgeVault, &bridgeVaultBrowse, func() { u.browseOpen("dlg.vault", "all", u.bridgeVault) }),
								},
							},
							Composite{
								AssignTo: &u.bridgePassRow,
								Layout:   VBox{MarginsZero: true, Spacing: 0},
								Children: []Widget{
									u.pathRow("bridge.passphrase.label", &bridgePassLabel, &u.bridgePass, &bridgePassBrowse, func() { u.browseOpen("dlg.passphrase", "all", u.bridgePass) }),
								},
							},
							u.pathRow("bridge.out.label", &bridgeOutLabel, &u.bridgeOut, &bridgeOutBrowse, func() { u.browseSave("dlg.bridge.save", "zip", "bridge.portable.zip", u.bridgeOut) }),
							u.infoBox("bridge.hint", &bridgeHint, 42),
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 8},
								Children: []Widget{
									PushButton{AssignTo: &bridgeExport, Text: u.tr("bridge.export"), MinSize: Size{Width: 170, Height: 30}, MaxSize: Size{Width: 170}, OnClicked: u.onBridgeExport},
									PushButton{AssignTo: &bridgeClear, Text: u.tr("common.clear"), MinSize: Size{Width: 92, Height: 30}, MaxSize: Size{Width: 92}, OnClicked: u.clearBridge},
									HSpacer{},
								},
							},
						},
					},
					{
						Title:  nativeEscapeMenuText(u.tr("tab.key")),
						Layout: VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 8},
						Children: []Widget{
							u.infoBox("key.intro", &keyIntro, 44),
							u.pathRow("key.ctkey.label", &keyCtkeyLabel, &u.keyCtkey, &keyCtkeyBrowse, func() { u.browseOpen("dlg.key.ctkey", "ctkey", u.keyCtkey) }),
							u.pathRow("key.portable.label", &keyPortableLabel, &u.keyPortable, &keyPortableBrowse, func() { u.browseOpen("dlg.key.portable", "zip", u.keyPortable) }),
							u.pathRow("key.vault.label", &keyVaultLabel, &u.keyVault, &keyVaultBrowse, func() { u.browseOpen("dlg.vault", "all", u.keyVault) }),
							u.pathRow("key.passphrase.label", &keyPassLabel, &u.keyPass, &keyPassBrowse, func() { u.browseOpen("dlg.passphrase", "all", u.keyPass) }),
							Label{AssignTo: &keyValueLabel, Text: u.tr("key.value.label")},
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 6},
								Children: []Widget{
									LineEdit{AssignTo: &u.keyEdit, ReadOnly: true, StretchFactor: 1},
									PushButton{AssignTo: &keyCopy, Text: u.tr("key.copy"), MinSize: Size{Width: 76, Height: 28}, MaxSize: Size{Width: 76}, Enabled: false, OnClicked: u.copyKey},
								},
							},
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 8},
								Children: []Widget{
									PushButton{AssignTo: &keyVerify, Text: u.tr("key.verify"), MinSize: Size{Width: 110, Height: 30}, MaxSize: Size{Width: 110}, OnClicked: u.onKeyVerify},
									PushButton{AssignTo: &keyReveal, Text: u.tr("key.reveal"), MinSize: Size{Width: 140, Height: 30}, MaxSize: Size{Width: 140}, OnClicked: u.onKeyReveal},
									PushButton{AssignTo: &keyClear, Text: u.tr("key.clear"), MinSize: Size{Width: 120, Height: 30}, MaxSize: Size{Width: 120}, OnClicked: u.clearKeyTab},
									HSpacer{},
								},
							},
						},
					},
					{
						Title:  nativeEscapeMenuText(u.tr("tab.lens")),
						Layout: VBox{Margins: Margins{Left: 10, Top: 10, Right: 10, Bottom: 10}, Spacing: 6},
						Children: []Widget{
							u.infoBox("lens.intro", &lensIntro, 40),
							u.infoBox("lens.help", &lensHelp, 40),
							u.pathRow("lens.archive.label", &lensArchiveLabel, &u.lensArchive, &lensArchiveBrowse, func() { u.browseOpen("dlg.lens.archive", "ctar", u.lensArchive) }),
							u.pathRow("lens.vault.label", &lensVaultLabel, &u.lensVault, &lensVaultBrowse, func() { u.browseOpen("dlg.vault", "all", u.lensVault) }),
							u.pathRow("lens.passphrase.label", &lensPassLabel, &u.lensPassphrase, &lensPassBrowse, func() { u.browseOpen("dlg.passphrase", "all", u.lensPassphrase) }),
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 6},
								Children: []Widget{
									Label{AssignTo: &lensModeLabel, Text: u.tr("lens.mode.label")},
									ComboBox{AssignTo: &u.lensMode, Model: []string{u.tr("lens.mode.search"), u.tr("lens.mode.list"), u.tr("lens.mode.read")}, CurrentIndex: nativeLensModeSearch, MinSize: Size{Width: 200}},
									CheckBox{AssignTo: &u.lensRegex, Text: u.tr("lens.regex")},
									CheckBox{AssignTo: &u.lensCase, Text: u.tr("lens.case")},
									HSpacer{},
								},
							},
							u.textRow("lens.query.label", &lensQueryLabel, &u.lensQuery),
							u.textRow("lens.path.label", &lensPathLabel, &u.lensPath),
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 6},
								Children: []Widget{
									Label{AssignTo: &lensMaxHitsLabel, Text: u.tr("lens.maxhits.label")},
									LineEdit{AssignTo: &u.lensMaxHits, Text: nativeLensDefaultMaxHits, MinSize: Size{Width: 110}, MaxSize: Size{Width: 110}},
									HSpacer{},
								},
							},
							Composite{
								Layout: HBox{MarginsZero: true, Spacing: 8},
								Children: []Widget{
									PushButton{AssignTo: &lensRun, Text: u.tr("lens.run"), MinSize: Size{Width: 160, Height: 30}, MaxSize: Size{Width: 160}, OnClicked: u.onLensRun},
									PushButton{AssignTo: &lensClear, Text: u.tr("common.clear"), MinSize: Size{Width: 92, Height: 30}, MaxSize: Size{Width: 92}, OnClicked: u.clearLens},
									HSpacer{},
								},
							},
							TextEdit{AssignTo: &u.lensResult, ReadOnly: true, VScroll: true, StretchFactor: 1, MinSize: Size{Height: 110}},
						},
					},
				},
			},
			Composite{
				Layout: VBox{MarginsZero: true, Spacing: 2},
				Children: []Widget{
					Label{AssignTo: &statusLabel, Text: u.tr("status.ready")},
					ProgressBar{AssignTo: &progress, MaxValue: 100, MinSize: Size{Height: 8}},
				},
			},
			TextEdit{AssignTo: &resultBox, ReadOnly: true, VScroll: true, MinSize: Size{Height: 58}, MaxSize: Size{Height: 58}},
			Composite{
				Layout: VBox{MarginsZero: true, Spacing: 0},
				Children: []Widget{
					Label{AssignTo: &footerNative, Text: u.tr("footer.native")},
					Label{AssignTo: &footerPortable, Text: u.tr("footer.portable")},
					Label{AssignTo: &footerVersion, Text: u.tr("footer.versionFmt")},
				},
			},
		},
	}).Create(); err != nil {
		return err
	}

	u.mw = mw
	u.tabs = tabs
	u.statusLabel = statusLabel
	u.resultBox = resultBox
	u.progress = progress
	u.footerVersion = footerVersion
	// The capture writer already bounds stdout/stderr; make sure the Win32
	// edit control can hold the largest possible result plus its warning.
	u.lensResult.SetMaxLength(nativeLensOutputLimit + nativeLensErrorLimit + 64<<10)

	u.bind("pack.recipients.label", packRecipLabel.SetText)
	u.bind("pack.profile.label", packProfileLabel.SetText)
	u.bind("extract.max.label", extractMaxLabel.SetText)
	u.bind("bridge.type.label", bridgeTypeLabel.SetText)
	u.bind("bridge.recipients.label", bridgeRecipLabel.SetText)
	u.bind("key.value.label", keyValueLabel.SetText)
	u.bind("lens.mode.label", lensModeLabel.SetText)
	u.bind("lens.maxhits.label", lensMaxHitsLabel.SetText)
	u.bind("lens.regex", u.lensRegex.SetText)
	u.bind("lens.case", u.lensCase.SetText)
	u.bind("footer.native", footerNative.SetText)
	u.bind("footer.portable", footerPortable.SetText)
	u.bind("footer.versionFmt", func(format string) error { return footerVersion.SetText(fmt.Sprintf(format, ctzipVersion)) })

	u.bindButton("common.addKeys", packAddKeys, true)
	u.bindButton("pack.create", packCreate, true)
	u.bindButton("common.clear", packClear, true)
	u.bindButton("extract.run", extractRun, true)
	u.bindButton("common.clear", extractClear, true)
	u.bindButton("common.addKeys", bridgeAddKeys, true)
	u.bindButton("bridge.export", bridgeExport, true)
	u.bindButton("common.clear", bridgeClear, true)
	u.bindButton("key.verify", keyVerify, true)
	u.bindButton("key.reveal", keyReveal, true)
	u.bindButton("key.copy", keyCopy, false)
	u.bindButton("key.clear", keyClear, false)
	u.bindButton("lens.run", lensRun, true)
	u.bindButton("common.clear", lensClear, true)

	u.busyButtons = append(u.busyButtons,
		packSrcBrowse, packOutBrowse, packAddKeys, packCreate, packClear,
		extractArchiveBrowse, extractOutBrowse, extractVaultBrowse, extractPassBrowse,
		extractPasswordBrowse, extractRun, extractClear,
		bridgeDirBrowse, bridgeCtarBrowse, bridgeAddKeys, bridgeVaultBrowse,
		bridgePassBrowse, bridgeOutBrowse, bridgeExport, bridgeClear,
		keyCtkeyBrowse, keyPortableBrowse, keyVaultBrowse, keyPassBrowse,
		keyVerify, keyReveal,
		lensArchiveBrowse, lensVaultBrowse, lensPassBrowse, lensRun, lensClear,
	)
	u.keyCopy = keyCopy
	_ = langZh
	_ = langEn

	tabs.CurrentIndexChanged().Attach(func() { u.clearKey() })
	u.bridgeType.CurrentIndexChanged().Attach(func() { u.syncBridgeMode() })
	u.lensMode.CurrentIndexChanged().Attach(func() { u.syncLensMode() })
	for _, edit := range []*walk.LineEdit{u.keyCtkey, u.keyPortable, u.keyVault, u.keyPass} {
		edit.TextChanged().Attach(func() { u.clearKey() })
	}
	mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		if u.busy {
			*canceled = true
			walk.MsgBox(mw, u.tr("dialog.busyCloseTitle"), u.tr("dialog.busyClose"), walk.MsgBoxOK|walk.MsgBoxIconInformation)
		}
	})

	if icon, err := walk.NewIconFromResourceId(1); err == nil {
		_ = mw.SetIcon(icon)
	}
	u.status = nativeStatus{kind: "ready"}
	u.applyLanguage(initialLang)
	u.setBusy(false)
	mw.Show()
	centerNativeWindow(mw)
	mw.Run()
	return nil
}

func centerNativeWindow(mw *walk.MainWindow) {
	b := mw.BoundsPixels()
	sw := int(win.GetSystemMetrics(win.SM_CXSCREEN))
	sh := int(win.GetSystemMetrics(win.SM_CYSCREEN))
	if sw <= 0 || sh <= 0 || b.Width <= 0 || b.Height <= 0 {
		return
	}
	x, y := (sw-b.Width)/2, (sh-b.Height)/2
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	_ = mw.SetBoundsPixels(walk.Rectangle{X: x, Y: y, Width: b.Width, Height: b.Height})
}

func (u *nativeUI) applyLanguage(lang string) {
	if lang != "en" {
		lang = "zh"
	}
	u.lang = lang
	u.text = nativeStrings(lang)
	for _, b := range u.bindings {
		_ = b.set(u.tr(b.key))
	}
	_ = u.mw.SetTitle(u.tr("app.title"))
	for i, key := range []string{"tab.pack", "tab.extract", "tab.bridge", "tab.key", "tab.lens"} {
		if page := u.tabs.Pages().At(i); page != nil {
			_ = page.SetTitle(nativeEscapeMenuText(u.tr(key)))
		}
	}
	u.refreshCombos()
	u.syncBridgeMode()
	u.syncLensMode()
	u.renderStatus()
}

func (u *nativeUI) refreshCombos() {
	profile := u.packProfile.CurrentIndex()
	if profile < 0 || profile > 2 {
		profile = 1
	}
	mode := u.bridgeType.CurrentIndex()
	if mode != nativeBridgeModeCtar {
		mode = nativeBridgeModeDir
	}
	lensMode := u.lensMode.CurrentIndex()
	if lensMode < nativeLensModeSearch || lensMode > nativeLensModeRead {
		lensMode = nativeLensModeSearch
	}
	_ = u.packProfile.SetModel([]string{u.tr("pack.profile.fast"), u.tr("pack.profile.balanced"), u.tr("pack.profile.max")})
	_ = u.packProfile.SetCurrentIndex(profile)
	_ = u.bridgeType.SetModel([]string{u.tr("bridge.type.dir"), u.tr("bridge.type.ctar")})
	_ = u.bridgeType.SetCurrentIndex(mode)
	_ = u.lensMode.SetModel([]string{u.tr("lens.mode.search"), u.tr("lens.mode.list"), u.tr("lens.mode.read")})
	_ = u.lensMode.SetCurrentIndex(lensMode)
}

// syncLensMode enables only the controls that apply to the selected Lens
// mode. Switching modes never clears the fields or the previous result.
func (u *nativeUI) syncLensMode() {
	if u.lensMode == nil {
		return
	}
	mode := u.lensMode.CurrentIndex()
	search := mode == nativeLensModeSearch
	read := mode == nativeLensModeRead
	if u.lensQuery != nil {
		u.lensQuery.SetEnabled(search)
		u.lensRegex.SetEnabled(search)
		u.lensCase.SetEnabled(search)
		u.lensMaxHits.SetEnabled(search)
	}
	if u.lensPath != nil {
		u.lensPath.SetEnabled(read)
	}
}

func (u *nativeUI) syncBridgeMode() {
	mode := u.bridgeType.CurrentIndex()
	if mode != nativeBridgeModeCtar {
		mode = nativeBridgeModeDir
	}
	for _, row := range []struct {
		visible bool
		w       *walk.Composite
	}{
		{mode == nativeBridgeModeDir, u.bridgeDirRow},
		{mode == nativeBridgeModeCtar, u.bridgeCtarRow},
		{mode == nativeBridgeModeCtar, u.bridgeVaultRow},
		{mode == nativeBridgeModeCtar, u.bridgePassRow},
	} {
		if row.w != nil {
			row.w.SetVisible(row.visible)
		}
	}
}

func (u *nativeUI) renderStatus() {
	s := u.status
	var label, details string
	switch s.kind {
	case "ready":
		label = u.tr("status.ready")
	case "working":
		label = u.tr("status.working")
	case "cleared":
		label = u.tr("status.cleared")
	case "success":
		label = u.tr("status.success")
		var lines []string
		if s.out != "" {
			lines = append(lines, fmt.Sprintf(u.tr("status.outFmt"), s.out))
		}
		if s.ctkey != "" {
			lines = append(lines, fmt.Sprintf(u.tr("status.ctkeyFmt"), s.ctkey))
		}
		if s.detail != "" {
			lines = append(lines, s.detail)
		}
		details = strings.Join(lines, "\r\n")
	case "failure":
		label = fmt.Sprintf(u.tr("status.failedFmt"), s.code)
		details = s.detail
		if details == "" && s.errorKey != "" {
			if s.errorKey == "status.noOutputFmt" {
				details = fmt.Sprintf(u.tr(s.errorKey), s.code)
			} else {
				details = u.tr(s.errorKey)
			}
		}
	case "infoKey":
		label = u.tr(s.infoKey)
		details = label
	case "detail":
		label = u.tr(s.infoKey) + s.detail
		details = label
	default:
		label = u.tr("status.ready")
	}
	_ = u.statusLabel.SetText(label)
	_ = u.resultBox.SetText(details)
}

func (u *nativeUI) setStatus(s nativeStatus) {
	u.status = s
	u.renderStatus()
}

func (u *nativeUI) setBusy(busy bool) {
	u.busy = busy
	for _, b := range u.busyButtons {
		b.SetEnabled(!busy)
	}
	if u.keyCopy != nil {
		u.keyCopy.SetEnabled(!busy && u.keyState.value != "")
	}
	if u.progress != nil {
		_ = u.progress.SetMarqueeMode(busy)
		if !busy {
			if u.status.kind == "success" {
				u.progress.SetValue(100)
			} else {
				u.progress.SetValue(0)
			}
		}
	}
}

func (u *nativeUI) validation(key string) {
	u.setStatus(nativeStatus{kind: "failure", code: exitUsage, errorKey: key})
	walk.MsgBox(u.mw, u.tr("dialog.validation"), u.tr(key), walk.MsgBoxOK|walk.MsgBoxIconWarning)
}

func (u *nativeUI) beginAction(action string, args []string, reveal bool, epoch uint64, out, ctkey string) {
	if u.busy {
		u.setStatus(nativeStatus{kind: "infoKey", infoKey: "status.busy"})
		return
	}
	u.setBusy(true)
	u.setStatus(nativeStatus{kind: "working"})
	go func() {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		res := nativeBuildResult(action, code, stdout.String(), stderr.String(), reveal)
		if u.mw != nil {
			u.mw.Synchronize(func() { u.finishAction(action, res, reveal, epoch, out, ctkey) })
		}
	}()
}

func (u *nativeUI) finishAction(action string, res nativeResult, reveal bool, epoch uint64, out, ctkey string) {
	if action == nativeActionLens {
		// Lens output lives only in the read-only result box on the Lens tab;
		// the shared status box just shows the completion/failure state.
		if u.lensResult != nil {
			_ = u.lensResult.SetText(res.Output)
		}
		if !res.OK {
			u.setStatus(nativeStatus{kind: "failure", code: res.Code, detail: res.Message, errorKey: res.ErrorKey})
		} else {
			u.setStatus(nativeStatus{kind: "success"})
		}
		u.setBusy(false)
		return
	}
	if action == nativeActionUnlock && res.OK && res.Revealed {
		if u.keyState.Accept(epoch, res.Key, reveal, u.tabs.CurrentIndex() == 3) {
			_ = u.keyEdit.SetText(res.Key)
			u.setStatus(nativeStatus{kind: "success", detail: res.Output})
		} else {
			_ = u.keyEdit.SetText("")
			u.setStatus(nativeStatus{kind: "infoKey", infoKey: "key.withheld"})
		}
		u.setBusy(false)
		return
	}
	if !res.OK {
		u.setStatus(nativeStatus{kind: "failure", code: res.Code, detail: res.Message, errorKey: res.ErrorKey})
		u.setBusy(false)
		return
	}
	u.setStatus(nativeStatus{kind: "success", out: out, ctkey: ctkey, detail: res.Output})
	u.setBusy(false)
}

func (u *nativeUI) onPackCreate() {
	form := nativePackForm{
		SourceDir: u.packSrcEdit.Text(), RecipientsRaw: u.packRecipients.Text(),
		Out: u.packOutEdit.Text(), ProfileIndex: u.packProfile.CurrentIndex(),
	}
	args, key := nativePackArgs(form)
	if key != "" {
		u.validation(key)
		return
	}
	u.clearKey()
	u.beginAction(nativeActionPack, args, false, 0, form.Out, "")
}

func (u *nativeUI) onExtractRun() {
	form := nativeExtractForm{
		Archive: u.extractArchive.Text(), Out: u.extractOut.Text(), Vault: u.extractVault.Text(),
		PassphraseFile: u.extractPass.Text(), PasswordFile: u.extractPassword.Text(), MaxOutput: u.extractMax.Text(),
	}
	args, key := nativeExtractArgs(form)
	if key != "" {
		u.validation(key)
		return
	}
	u.clearKey()
	u.beginAction(nativeActionExtract, args, false, 0, form.Out, "")
}

func (u *nativeUI) onLensRun() {
	if u.busy {
		u.setStatus(nativeStatus{kind: "infoKey", infoKey: "status.busy"})
		return
	}
	form := nativeLensForm{
		Archive: u.lensArchive.Text(), Vault: u.lensVault.Text(), PassphraseFile: u.lensPassphrase.Text(),
		Mode: u.lensMode.CurrentIndex(), Query: u.lensQuery.Text(), Path: u.lensPath.Text(),
		Regex: u.lensRegex.Checked(), CaseSensitive: u.lensCase.Checked(), MaxHits: strings.TrimSpace(u.lensMaxHits.Text()),
	}
	args, key := nativeLensArgs(form)
	if key != "" {
		u.validation(key)
		if u.lensResult != nil {
			_ = u.lensResult.SetText(u.tr(key))
		}
		return
	}
	u.startLens(args)
}

// startLens runs `ctzip lens` through the same in-process run() entry point as
// the other tabs, with bounded writers so a large result can never grow
// memory without limit. The query and result are never logged or persisted.
func (u *nativeUI) startLens(args []string) {
	if u.busy {
		u.setStatus(nativeStatus{kind: "infoKey", infoKey: "status.busy"})
		return
	}
	if u.lensResult != nil {
		_ = u.lensResult.SetText("")
	}
	u.setBusy(true)
	u.setStatus(nativeStatus{kind: "working"})
	lang := u.lang
	go func() {
		stdout := newNativeCappedBuffer(nativeLensOutputLimit)
		stderr := newNativeCappedBuffer(nativeLensErrorLimit)
		code := run(args, stdout, stderr)
		res := nativeLensBuildResult(code, stdout.String(), stderr.String(), stdout.Dropped(), stderr.Dropped(), lang)
		if u.mw != nil {
			u.mw.Synchronize(func() { u.finishAction(nativeActionLens, res, false, 0, "", "") })
		}
	}()
}

func (u *nativeUI) onBridgeExport() {
	form := nativeBridgeForm{
		InputMode: u.bridgeType.CurrentIndex(), SourceDir: u.bridgeDir.Text(), InputCtar: u.bridgeCtar.Text(),
		RecipientsRaw: u.bridgeRecipients.Text(), Vault: u.bridgeVault.Text(), PassphraseFile: u.bridgePass.Text(),
		OutZip: u.bridgeOut.Text(),
	}
	args, key := nativeBridgeArgs(form)
	if key != "" {
		u.validation(key)
		return
	}
	u.clearKey()
	u.beginAction(nativeActionExport, args, false, 0, form.OutZip, form.OutZip[:len(form.OutZip)-4]+".ctkey")
}

func (u *nativeUI) onKeyVerify() { u.startUnlock(false) }

func (u *nativeUI) onKeyReveal() { u.startUnlock(true) }

func (u *nativeUI) startUnlock(reveal bool) {
	// Submitting any unlock action clears any previously shown key and
	// invalidates a still-running reveal whose result has not arrived yet.
	u.clearKey()
	if u.busy {
		u.setStatus(nativeStatus{kind: "infoKey", infoKey: "status.busy"})
		return
	}
	form := nativeUnlockForm{
		Ctkey: u.keyCtkey.Text(), Portable: u.keyPortable.Text(), Vault: u.keyVault.Text(),
		PassphraseFile: u.keyPass.Text(), Reveal: reveal,
	}
	args, key := nativeUnlockArgs(form)
	if key != "" {
		u.validation(key)
		return
	}
	if reveal {
		choice := walk.MsgBox(u.mw, u.tr("key.confirm.title"), u.tr("key.confirm"), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion|walk.MsgBoxDefButton2)
		if choice != walk.DlgCmdYes {
			u.setStatus(nativeStatus{kind: "infoKey", infoKey: "key.hidden"})
			return
		}
	}
	u.beginAction(nativeActionUnlock, args, reveal, u.keyState.Epoch(), "", "")
}

func (u *nativeUI) clearKey() {
	u.keyState.Clear()
	if u.keyEdit != nil {
		_ = u.keyEdit.SetText("")
	}
	if u.keyCopy != nil && !u.busy {
		u.keyCopy.SetEnabled(false)
	}
}

func (u *nativeUI) copyKey() {
	if u.keyState.value == "" {
		u.setStatus(nativeStatus{kind: "infoKey", infoKey: "key.none"})
		return
	}
	if err := walk.Clipboard().SetText(u.keyState.value); err != nil {
		u.setStatus(nativeStatus{kind: "detail", infoKey: "key.copy.failed", detail: err.Error()})
		return
	}
	u.setStatus(nativeStatus{kind: "infoKey", infoKey: "key.copied"})
}

func (u *nativeUI) clearPack() {
	_ = u.packSrcEdit.SetText("")
	_ = u.packRecipients.SetText("")
	_ = u.packOutEdit.SetText("")
	_ = u.packProfile.SetCurrentIndex(1)
	u.setStatus(nativeStatus{kind: "cleared"})
}

func (u *nativeUI) clearExtract() {
	for _, edit := range []*walk.LineEdit{u.extractArchive, u.extractOut, u.extractVault, u.extractPass, u.extractPassword, u.extractMax} {
		_ = edit.SetText("")
	}
	u.clearKey()
	u.setStatus(nativeStatus{kind: "cleared"})
}

func (u *nativeUI) clearBridge() {
	for _, edit := range []*walk.LineEdit{u.bridgeDir, u.bridgeCtar, u.bridgeVault, u.bridgePass, u.bridgeOut} {
		_ = edit.SetText("")
	}
	_ = u.bridgeRecipients.SetText("")
	_ = u.bridgeType.SetCurrentIndex(0)
	u.syncBridgeMode()
	u.clearKey()
	u.setStatus(nativeStatus{kind: "cleared"})
}

func (u *nativeUI) clearKeyTab() {
	for _, edit := range []*walk.LineEdit{u.keyCtkey, u.keyPortable, u.keyVault, u.keyPass} {
		_ = edit.SetText("")
	}
	u.clearKey()
	u.setStatus(nativeStatus{kind: "cleared"})
}

func (u *nativeUI) clearLens() {
	for _, edit := range []*walk.LineEdit{u.lensArchive, u.lensVault, u.lensPassphrase, u.lensQuery, u.lensPath, u.lensMaxHits} {
		_ = edit.SetText("")
	}
	_ = u.lensMaxHits.SetText(nativeLensDefaultMaxHits)
	u.lensRegex.SetChecked(false)
	u.lensCase.SetChecked(false)
	_ = u.lensMode.SetCurrentIndex(nativeLensModeSearch)
	u.syncLensMode()
	if u.lensResult != nil {
		_ = u.lensResult.SetText("")
	}
	u.setStatus(nativeStatus{kind: "cleared"})
}

func nativeInitialDir(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		cwd, _ := os.Getwd()
		return cwd
	}
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return path
		}
		return filepath.Dir(path)
	}
	if strings.HasSuffix(path, `\`) || strings.HasSuffix(path, "/") {
		return path
	}
	if strings.ContainsAny(path, `\/:`) {
		return filepath.Dir(path)
	}
	return ""
}

func (u *nativeUI) showFileError(err error) {
	if err == nil {
		return
	}
	u.setStatus(nativeStatus{kind: "detail", infoKey: "dialog.failed", detail: ": " + err.Error()})
	walk.MsgBox(u.mw, u.tr("dialog.failed"), err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
}

func (u *nativeUI) browseDir(titleKey string, edit *walk.LineEdit) {
	dlg := new(walk.FileDialog)
	dlg.Title = u.tr(titleKey)
	dlg.InitialDirPath = nativeInitialDir(edit.Text())
	ok, err := dlg.ShowBrowseFolder(u.mw)
	if err != nil {
		u.showFileError(err)
		return
	}
	if ok {
		_ = edit.SetText(dlg.FilePath)
	}
}

func (u *nativeUI) browseNewOutputDir(edit *walk.LineEdit) {
	dlg := new(walk.FileDialog)
	dlg.Title = u.tr("dlg.extract.out")
	dlg.InitialDirPath = nativeInitialDir(edit.Text())
	ok, err := dlg.ShowBrowseFolder(u.mw)
	if err != nil {
		u.showFileError(err)
		return
	}
	if !ok {
		return
	}
	candidate := filepath.Join(dlg.FilePath, "ctzip-output")
	for i := 2; ; i++ {
		if _, statErr := os.Stat(candidate); os.IsNotExist(statErr) {
			break
		}
		candidate = filepath.Join(dlg.FilePath, fmt.Sprintf("ctzip-output-%d", i))
	}
	_ = edit.SetText(candidate)
}

func (u *nativeUI) browseOpen(titleKey, kind string, edit *walk.LineEdit) {
	dlg := new(walk.FileDialog)
	dlg.Title = u.tr(titleKey)
	dlg.Filter = nativeFileFilter(u.lang, kind)
	dlg.InitialDirPath = nativeInitialDir(edit.Text())
	ok, err := dlg.ShowOpen(u.mw)
	if err != nil {
		u.showFileError(err)
		return
	}
	if ok {
		_ = edit.SetText(dlg.FilePath)
	}
}

func (u *nativeUI) browseSave(titleKey, kind, defaultName string, edit *walk.LineEdit) {
	dlg := new(walk.FileDialog)
	dlg.Title = u.tr(titleKey)
	dlg.Filter = nativeFileFilter(u.lang, kind)
	current := strings.TrimSpace(edit.Text())
	if current == "" {
		dlg.FilePath = defaultName
	} else {
		dlg.FilePath = current
		dlg.InitialDirPath = nativeInitialDir(current)
	}
	ok, err := dlg.ShowSave(u.mw)
	if err != nil {
		u.showFileError(err)
		return
	}
	if !ok {
		return
	}
	path := dlg.FilePath
	if kind == "ctar" {
		path = nativeEnsureExtension(path, ".ctar")
	} else {
		path = nativeEnsurePortableZip(path)
	}
	_ = edit.SetText(path)
}

func (u *nativeUI) addPublicKeys(recipients *walk.TextEdit) {
	dlg := new(walk.FileDialog)
	dlg.Title = u.tr("dlg.pack.keys")
	dlg.Filter = nativeFileFilter(u.lang, "key")
	ok, err := dlg.ShowOpenMultiple(u.mw)
	if err != nil {
		u.showFileError(err)
		return
	}
	if !ok || len(dlg.FilePaths) == 0 {
		return
	}
	existing := strings.TrimRight(recipients.Text(), "\r\n")
	if existing == "" {
		_ = recipients.SetText(strings.Join(dlg.FilePaths, "\r\n"))
		return
	}
	_ = recipients.SetText(existing + "\r\n" + strings.Join(dlg.FilePaths, "\r\n"))
}
