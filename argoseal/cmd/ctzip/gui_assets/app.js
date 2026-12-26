/*
 * CTZIP local GUI.
 *
 * Security notes for this file:
 *  - The session token is read from the URL fragment, kept ONLY in memory and
 *    stripped from the address bar with history.replaceState. It is not put in
 *    persistent client storage, cookies, request URLs or logs.
 *  - The Bridge Key is never logged. It is shown only after an explicit request
 *    (backend reveal=true) and a confirmation, then kept in memory plus one
 *    read-only input. Clearing/tab switch/leaving the page empties the input
 *    and drops the JS reference. JS strings cannot be reliably zeroised.
 *  - DOM is built with createElement/textContent only. No diagnostic logging
 *    and no external resources.
 */
(function () {
  'use strict';

  var I18N = {
    zh: {
      'doc.title': 'CTZIP — 本地图形界面',
      'skip': '跳到主要内容',
      'brand.tagline': '本地加密归档与兼容桥',
      'lang.label': '界面语言',
      'boot.heading': '无法连接图形界面会话',
      'boot.noToken': '未找到会话令牌。请使用运行 ctzip gui 时终端打印的完整地址（包含 #token=…）打开本页面。',
      'boot.unauthorized': '会话令牌缺失、无效或已过期。请重新运行 ctzip gui，并打开终端打印的完整地址。',
      'boot.disconnected': '无法连接本地 CTZIP 服务。请确认终端中的 ctzip gui 仍在运行，然后重新打开它打印的地址。',
      'nav.label': '工作区',
      'tab.create': '安全归档',
      'tab.extract': '打开与解压',
      'tab.bridge': 'WinRAR 便携导出',
      'tab.key': 'Bridge Key / 兼容口令',
      'tab.lens': '文献检索',
      'lens.heading': '文献检索（Literature Lens）',
      'lens.lead': '通过 Vault 在本机内存中读取原生 .ctar 内的文本，可全文检索、列出文本文件或读取单个文本；不需要解压，也不会把成员或结果写入磁盘。每次执行都会验证并扫描整个归档。',
      'lens.archive.label': '.ctar 归档文件',
      'lens.archive.placeholder': '原生 .ctar 归档的完整路径',
      'lens.archive.help': '仅接受原生 .ctar（A2-S）；不读取 zip / 7z / rar 等其他格式。',
      'lens.vault.label': 'Vault 文件',
      'lens.vault.placeholder': 'Vault 文件的完整路径',
      'lens.vault.help': '用于在内存中解封归档的 Vault；必须与 .ctar 配套。',
      'lens.passphrase.label': 'Vault 口令文件',
      'lens.passphrase.placeholder': 'Vault 口令文件的完整路径',
      'lens.passphrase.help': '填写口令文件的路径，不是口令本身；此图形界面不会在终端提示口令。',
      'lens.mode.label': '模式',
      'lens.mode.search': '全文检索',
      'lens.mode.list': '列出文本文件',
      'lens.mode.show': '读取文本文件',
      'lens.mode.help': '切换模式只启用对应字段，已输入的内容和已有结果都会保留。',
      'lens.query.label': '查询文本',
      'lens.query.placeholder': '要检索的文字',
      'lens.query.help': '按原文传入；默认 Unicode 大小写不敏感。勾选“正则表达式”后按 Go RE2 语法解释。',
      'lens.regex': '正则表达式',
      'lens.case': '区分大小写',
      'lens.maxhits.label': '最大命中数',
      'lens.maxhits.placeholder': '默认 1000',
      'lens.maxhits.help': '0–1,000,000 的整数；0 表示不限制，留空使用命令行默认 1000。命中数上限不限制底层扫描与内存占用。',
      'lens.path.label': '文本路径（归档内）',
      'lens.path.placeholder': '例如 docs/notes.txt',
      'lens.path.help': '归档内的文本成员路径，不是本机文件路径；目标必须是 Lens 认可的文本文件，否则报错。',
      'lens.note': '安全提示：文本只能通过 Vault 在内存中解密和读取，不落盘；每次执行都会读取并验证整个归档，命中或原文只有在完整校验通过后才会返回。浏览器版未暴露扩展名、编码、行上限、JSON 等高级选项，使用 Lens 默认文本扩展名。',
      'lens.run.search': '检索',
      'lens.run.list': '列出文本',
      'lens.run.show': '读取文本',
      'lens.result.title': '结果（只读）',
      'lens.result.label': '检索结果（只读）',
      'lens.result.note': '只显示成功输出或失败信息与退出码。最多保留 4 MiB stdout 和 1 MiB stderr，超出会截断并提示。结果只存在于本页内存，不会自动写入文件或 localStorage（语言偏好除外）。',
      'lens.empty': '（没有输出）',
      'lens.truncated': '结果超过浏览器版上限：只保留了 stdout 的前 4 MiB 和 stderr 的前 1 MiB；底层检索仍会形成完整结果，可能占用更多内存。',
      'lens.field.mode': '请求包含当前动作或模式不接受的字段。',
      'lens.archive.required': '请填写 .ctar 归档文件的路径。',
      'lens.archive.ext': 'Lens 只接受 .ctar 归档文件（路径必须以 .ctar 结尾）。',
      'lens.vault.required': '请填写 Vault 文件的路径。',
      'lens.query.required': '请填写要检索的查询文本。',
      'lens.path.required': '请填写归档内的文本路径。',
      'lens.maxhits': '最大命中数必须是 0–1,000,000 的整数（0 表示不限制，留空使用默认 1000）。',
      'lens.mode': '无效的检索模式。',
      'create.heading': '创建安全归档',
      'create.lead': '把文件夹打包为原生 .ctar。可添加多个收件人的公钥文件；输出不会被覆盖。',
      'create.input.label': '源文件夹',
      'create.input.placeholder': '源文件夹的完整路径',
      'create.input.help': '要打包的目录。符号链接、设备等特殊条目会被拒绝。',
      'create.to.label': '收件人公钥文件（可多个）',
      'create.to.placeholder': '每行一个公钥文件路径',
      'create.to.help': '每行一个公钥文件路径；点击“浏览并添加”可逐个选择。',
      'create.out.label': '输出 .ctar 文件',
      'create.out.placeholder': '输出 .ctar 文件的完整路径',
      'create.out.help': '输出文件不得已存在。点击“浏览…”可选择保存文件夹。',
      'create.profile.label': '压缩配置',
      'create.profile.help': 'fast / balanced / max 对应压缩级别 1 / 5 / 9；默认 balanced。',
      'opt.fast': 'fast — 更快',
      'opt.balanced': 'balanced — 默认',
      'opt.max': 'max — 更小',
      'action.create': '创建 .ctar',
      'action.browse': '浏览…',
      'action.browseAdd': '浏览并添加…',
      'action.clear': '清空',
      'extract.heading': '打开并解压归档',
      'extract.lead': '自动按内容识别 .ctar、.zip、.tar、.7z、.rar，并解压到新的输出文件夹；不会覆盖已有目录，也不会自动递归解压其中的归档。',
      'extract.archive.label': '归档文件',
      'extract.archive.placeholder': '归档文件的完整路径',
      'extract.archive.help': '按结构识别格式；已知后缀与内容不符时会拒绝。',
      'extract.out.label': '输出文件夹（新建）',
      'extract.out.placeholder': '新的输出文件夹完整路径',
      'extract.out.help': '不得是已存在的目录；完成后一次性提交，失败不留半成品。',
      'extract.vault.label': 'Vault 文件',
      'extract.vault.placeholder': 'Vault 文件的完整路径（仅原生 .ctar）',
      'extract.vault.help': '原生 .ctar 必填；其他格式不要填写。',
      'extract.passphrase.label': 'Vault 口令文件',
      'extract.passphrase.placeholder': 'Vault 口令文件的完整路径',
      'extract.passphrase.help': 'Vault 的口令文件，不是口令本身；填写 Vault 时必填。',
      'extract.password.label': '归档密码文件（可选）',
      'extract.password.placeholder': '归档密码文件的完整路径（可选）',
      'extract.password.help': '仅用于加密的 zip / 7z / rar；不要与 Vault 口令文件混用。',
      'extract.max.label': '最大解压量（可选）',
      'extract.max.placeholder': '默认 8GiB；例如 1GiB、512M',
      'extract.max.help': '按各后端语义限制解压输出；不是时间或内存硬上限。',
      'extract.note': '加密 ZIP/7z/RAR 需要“归档密码文件”；不支持 ZipCrypto、分卷、SFX 或自动递归；7z 不承诺抗资源消耗攻击。',
      'action.extract': '打开并解压',
      'bridge.heading': '导出 WinRAR 便携副本',
      'bridge.lead': '把目录或原生 .ctar 导出为 .portable.zip 和配套 .ctkey。每次导出都会生成新的随机 Bridge Key。',
      'bridge.warn.title': '这是独立的降级副本，不是与 .ctar 同等安全的存档。',
      'bridge.warn.body': '便携 ZIP 使用 WinZip AES-256 AE-2：每文件认证标签为 80-bit，PBKDF2-HMAC-SHA1 1000 轮；文件名、目录结构和大小明文可见。拿到 Bridge Key 的人即可解密内容；没有发送者认证，也没有强制到期或撤销。WinRAR 真机尚未验收。',
      'bridge.kind.legend': '输入类型',
      'bridge.kind.dir': '文件夹',
      'bridge.kind.ctar': '原生 .ctar',
      'bridge.input.dir.label': '源文件夹',
      'bridge.input.ctar.label': '原生 .ctar 文件',
      'bridge.input.placeholder.dir': '源文件夹的完整路径',
      'bridge.input.placeholder.ctar': '原生 .ctar 文件的完整路径',
      'bridge.input.help': '.ctar 输入需要 Vault 与 Vault 口令文件；目录输入不需要。',
      'bridge.to.help': '目录输入和 .ctar 输入都需要至少一个收件人公钥文件。',
      'bridge.vault.help': '仅 .ctar 输入需要；必须是能解开该归档的 Vault。',
      'bridge.passphrase.help': '仅 .ctar 输入需要；图形界面不会在终端提示口令。',
      'bridge.out.label': '输出 .portable.zip 文件',
      'bridge.out.placeholder': '输出 .portable.zip 文件的完整路径',
      'bridge.out.help': '必须以 .zip 结尾；将在同一目录自动生成同 basename 的 .ctkey。两份文件不得已存在。',
      'action.export': '导出便携副本',
      'key.heading': 'Bridge Key / 兼容口令',
      'key.lead': '用 Vault 解锁 .ctkey 并查看验证摘要。默认只验证，不显示密钥；只有点击“显示 Bridge Key…”并再次确认后，才会显示 64 位十六进制 Bridge Key。',
      'key.ctkey.label': '.ctkey 胶囊文件',
      'key.ctkey.placeholder': '.ctkey 胶囊文件的完整路径',
      'key.ctkey.help': '由便携导出生成；它不是归档，不能用于解压。',
      'key.portable.label': '配套 .portable.zip（可选）',
      'key.portable.placeholder': '配套 .portable.zip 的完整路径（可选）',
      'key.portable.help': '提供后核对 ZIP 布局和清单（只读）。',
      'key.vault.label': 'Vault 文件',
      'key.vault.placeholder': 'Vault 文件的完整路径',
      'key.vault.help': '必须是能解开该 .ctkey 的本机 Vault。',
      'key.passphrase.label': 'Vault 口令文件',
      'key.passphrase.placeholder': 'Vault 口令文件的完整路径',
      'key.passphrase.help': '在此图形界面中必填；它是 Vault 的口令文件，不是 Bridge Key。',
      'action.verify': '仅验证',
      'action.reveal': '显示 Bridge Key…',
      'key.panel.title': 'Bridge Key — 请妥善保存',
      'key.label': 'Bridge Key（只读）',
      'key.panel.note': '密钥只在此标签页内存中显示；切换标签页、清空或离开页面即清除。复制后剪贴板由操作系统和其他应用共享，本程序不会自动清空剪贴板。',
      'action.copy': '复制',
      'action.hide': '隐藏并清除',
      'confirm.reveal': '显示 Bridge Key 会把 64 位十六进制密钥显示在当前屏幕上。请确认周围没有旁人、屏幕共享或录屏已关闭。继续吗？',
      'footer.native': '默认 .ctar 使用 Cantong-S（A2-S）原生加密与认证。',
      'footer.portable': '仅 .portable.zip 是兼容 WinRAR 的降级副本，受 WinZip AES-256 AE-2 与 Bridge Key 保护，安全性不等同于 .ctar。',
      'footer.proto': '实验原型：未经外部安全审计，未在 UOS 真机上完成测试。界面仅通过本机回环地址提供服务，关闭服务请在此终端按 Ctrl+C。',
      'footer.protoDesktop': '实验原型：未经外部安全审计，未在 UOS 真机上完成测试。界面仅通过本机回环地址提供服务，关闭窗口即退出。',
      'footer.versionPrefix': '版本',
      'browse.title.file': '选择文件',
      'browse.title.dir': '选择文件夹',
      'browse.title.save': '选择输出位置',
      'browse.title.any': '选择文件或文件夹',
      'browse.path.label': '当前路径',
      'browse.go': '前往',
      'browse.up': '上一级',
      'browse.closeAria': '关闭',
      'browse.cancel': '取消',
      'browse.selectDir': '选择此文件夹',
      'browse.loading': '正在读取文件夹…',
      'browse.empty': '此文件夹中没有可选择的项目。',
      'browse.truncated': '条目过多，只显示前 2,000 项。请直接输入路径。',
      'browse.listAria': '文件夹内容',
      'browse.rootsLabel': '位置：',
      'browse.dirTag': '目录',
      'browse.fileTag': '文件',
      'browse.error': '无法读取文件夹：',
      'status.working': '处理中…',
      'status.success': '成功',
      'status.failed': '失败',
      'status.exitCode': '退出码',
      'status.busy': '另一个操作正在进行，请稍后重试。',
      'status.unauthorized': '会话令牌缺失或无效。请使用启动时终端打印的完整地址重新打开本页面。',
      'status.badResponse': '无法解析服务响应。',
      'status.badRequest': '请求无效，已被拒绝。',
      'status.required': '请填写所有必填项。',
      'status.disconnected': '无法连接本地 CTZIP 服务。请确认 ctzip gui 仍在运行。',
      'recipients.required': '请至少填写一个收件人公钥文件。',
      'passphrase.required': '使用 Vault 时必须提供 Vault 口令文件；图形界面不会在终端提示口令。',
      'result.pack': '已创建 .ctar 归档：',
      'result.extract': '已解压到新文件夹：',
      'result.export': '已导出便携副本：',
      'result.exportKey': '配套胶囊：',
      'result.verify': '验证完成。',
      'result.reveal': '已解锁；Bridge Key 显示在下方只读框中。',
      'result.keyCleared': '已从页面清除 Bridge Key。',
      'result.details': '详细输出',
      'exit.0': '成功',
      'exit.2': '用法或参数错误',
      'exit.3': '认证失败（Vault、口令或密钥校验失败）',
      'exit.4': '格式错误或不受支持',
      'exit.5': '读写或 I/O 错误',
      'exit.6': '策略拒绝（路径、冲突、输出已存在或清单不符）',
      'exit.7': '超出资源上限或服务忙',
      'exit.8': '内部错误',
      'exit.unknown': '未分类的错误',
      'copy.done': '已复制到剪贴板。剪贴板不由此页面管理，用完后请自行清除。',
      'copy.failed': '复制失败；请在只读框中手动选择并复制。'
    },
    en: {
      'doc.title': 'CTZIP — Local graphical interface',
      'skip': 'Skip to main content',
      'brand.tagline': 'Local encrypted archives and compatibility bridge',
      'lang.label': 'Interface language',
      'boot.heading': 'Cannot connect to the graphical session',
      'boot.noToken': 'No session token was found. Open this page with the full address printed by ctzip gui in the terminal (it contains #token=…).',
      'boot.unauthorized': 'The session token is missing, invalid or expired. Start ctzip gui again and open the full address it prints.',
      'boot.disconnected': 'The local CTZIP service could not be reached. Check that ctzip gui is still running in the terminal, then reopen the address it printed.',
      'nav.label': 'Workspaces',
      'tab.create': 'Secure archive',
      'tab.extract': 'Open & extract',
      'tab.bridge': 'WinRAR bridge',
      'tab.key': 'Bridge Key',
      'tab.lens': 'Literature Lens',
      'lens.heading': 'Literature Lens',
      'lens.lead': 'Read text inside a native .ctar through your Vault, in memory: search full text, list text files or read one text file. Nothing is extracted or written to disk. Every run verifies and scans the whole archive.',
      'lens.archive.label': '.ctar archive',
      'lens.archive.placeholder': 'Full path to the native .ctar archive',
      'lens.archive.help': 'Only native .ctar (A2-S) archives are accepted; zip / 7z / rar and other formats are not read.',
      'lens.vault.label': 'Vault file',
      'lens.vault.placeholder': 'Full path to the Vault file',
      'lens.vault.help': 'The Vault used to open the archive in memory; it must match the .ctar.',
      'lens.passphrase.label': 'Vault passphrase file',
      'lens.passphrase.placeholder': 'Full path to the Vault passphrase file',
      'lens.passphrase.help': 'The path to the passphrase file, not the passphrase itself. This GUI never prompts for a passphrase in the terminal.',
      'lens.mode.label': 'Mode',
      'lens.mode.search': 'Full-text search',
      'lens.mode.list': 'List text files',
      'lens.mode.show': 'Read a text file',
      'lens.mode.help': 'Switching modes only enables the matching fields; entered values and the existing result are kept.',
      'lens.query.label': 'Query text',
      'lens.query.placeholder': 'Text to search for',
      'lens.query.help': 'Passed through as entered; case-insensitive by default. With “Regex” selected it is interpreted as a Go RE2 regular expression.',
      'lens.regex': 'Regex',
      'lens.case': 'Case-sensitive',
      'lens.maxhits.label': 'Maximum hits',
      'lens.maxhits.placeholder': 'Default 1000',
      'lens.maxhits.help': 'An integer from 0 to 1,000,000; 0 means unlimited and an empty value uses the CLI default of 1000. The hit limit does not bound the scan or memory use.',
      'lens.path.label': 'Text path (inside the archive)',
      'lens.path.placeholder': 'e.g. docs/notes.txt',
      'lens.path.help': 'A text member path inside the archive, not a host file path. The target must be a text file recognized by Lens, or the run fails.',
      'lens.note': 'Security note: text is decrypted and read in memory through the Vault and is never written to disk. Every run reads and verifies the whole archive; hits or text are returned only after full verification succeeds. The browser edition does not expose the advanced options for extensions, encoding, line limits or JSON; it uses the Lens default text extensions.',
      'lens.run.search': 'Search',
      'lens.run.list': 'List text',
      'lens.run.show': 'Read text',
      'lens.result.title': 'Result (read-only)',
      'lens.result.label': 'Lens result (read-only)',
      'lens.result.note': 'Shows successful output or the failure message and exit code. At most 4 MiB of stdout and 1 MiB of stderr are retained; anything beyond that is truncated with a notice. The result exists only in this page’s memory and is never saved automatically; the language preference is the only browser-side preference kept.',
      'lens.empty': '(no output)',
      'lens.truncated': 'Result exceeded the browser-edition limits: only the first 4 MiB of stdout and the first 1 MiB of stderr were kept. The underlying run still builds the full result in memory and may use more memory.',
      'lens.field.mode': 'The request contains a field that is not accepted for this action or mode.',
      'lens.archive.required': 'Enter the path to the .ctar archive.',
      'lens.archive.ext': 'Lens accepts only .ctar archives (the path must end in .ctar).',
      'lens.vault.required': 'Enter the path to the Vault file.',
      'lens.query.required': 'Enter the query text to search for.',
      'lens.path.required': 'Enter the text path inside the archive.',
      'lens.maxhits': 'Maximum hits must be an integer from 0 to 1,000,000 (0 means unlimited; empty uses the default of 1000).',
      'lens.mode': 'Invalid Lens mode.',
      'create.heading': 'Create a secure archive',
      'create.lead': 'Pack a folder into a native .ctar archive. You can add recipient public-key files for several people; existing outputs are never overwritten.',
      'create.input.label': 'Source folder',
      'create.input.placeholder': 'Full path to the source folder',
      'create.input.help': 'The folder to pack. Symbolic links, devices and other special entries are rejected.',
      'create.to.label': 'Recipient public-key files (one or more)',
      'create.to.placeholder': 'One public-key file path per line',
      'create.to.help': 'One public-key file path per line. Use “Browse & add…” to pick files one by one.',
      'create.out.label': 'Output .ctar file',
      'create.out.placeholder': 'Full path for the output .ctar file',
      'create.out.help': 'The output file must not exist. “Browse…” lets you choose the destination folder.',
      'create.profile.label': 'Compression profile',
      'create.profile.help': 'fast / balanced / max map to compression levels 1 / 5 / 9; balanced is the default.',
      'opt.fast': 'fast — faster',
      'opt.balanced': 'balanced — default',
      'opt.max': 'max — smaller',
      'action.create': 'Create .ctar',
      'action.browse': 'Browse…',
      'action.browseAdd': 'Browse & add…',
      'action.clear': 'Clear',
      'extract.heading': 'Open and extract an archive',
      'extract.lead': 'Detect .ctar, .zip, .tar, .7z and .rar by content and extract into a new output folder. Existing folders are never overwritten, and nested archives are not extracted recursively.',
      'extract.archive.label': 'Archive file',
      'extract.archive.placeholder': 'Full path to the archive file',
      'extract.archive.help': 'The format is detected from the bytes; a known extension that contradicts the content is rejected.',
      'extract.out.label': 'Output folder (new)',
      'extract.out.placeholder': 'Full path for the new output folder',
      'extract.out.help': 'Must not already exist. The result is committed in one step only after full success; failures leave no partial output.',
      'extract.vault.label': 'Vault file',
      'extract.vault.placeholder': 'Full path to the Vault file (native .ctar only)',
      'extract.vault.help': 'Required for a native .ctar; leave empty for other formats.',
      'extract.passphrase.label': 'Vault passphrase file',
      'extract.passphrase.placeholder': 'Full path to the Vault passphrase file',
      'extract.passphrase.help': 'The Vault passphrase file, not the passphrase itself. Required whenever a Vault is filled in.',
      'extract.password.label': 'Archive password file (optional)',
      'extract.password.placeholder': 'Full path to the archive password file (optional)',
      'extract.password.help': 'Only for encrypted zip / 7z / rar archives; do not mix it up with the Vault passphrase file.',
      'extract.max.label': 'Maximum output (optional)',
      'extract.max.placeholder': 'Default 8GiB; e.g. 1GiB or 512M',
      'extract.max.help': "Limits extracted output according to each backend's semantics; it is not a hard time or memory limit.",
      'extract.note': 'Encrypted ZIP/7z/RAR archives need an archive password file. ZipCrypto, multi-volume archives, SFX and automatic recursion are unsupported; 7z is not hardened against resource-exhaustion attacks.',
      'action.extract': 'Open & extract',
      'bridge.heading': 'Export a portable WinRAR copy',
      'bridge.lead': 'Export a folder or a native .ctar as a .portable.zip plus a matching .ctkey. Every export generates a fresh random Bridge Key.',
      'bridge.warn.title': 'This is a separate downgraded copy, not an archive with the same protection as .ctar.',
      'bridge.warn.body': 'The portable ZIP uses WinZip AES-256 AE-2: 80-bit authentication tags per file and PBKDF2-HMAC-SHA1 with 1000 rounds. File names, folder structure and sizes are visible in plaintext. Anyone with the Bridge Key can decrypt the content; there is no sender authentication and no enforced expiry or revocation. WinRAR has not been acceptance-tested on real hardware.',
      'bridge.kind.legend': 'Input type',
      'bridge.kind.dir': 'Folder',
      'bridge.kind.ctar': 'Native .ctar',
      'bridge.input.dir.label': 'Source folder',
      'bridge.input.ctar.label': 'Native .ctar file',
      'bridge.input.placeholder.dir': 'Full path to the source folder',
      'bridge.input.placeholder.ctar': 'Full path to the native .ctar file',
      'bridge.input.help': '.ctar input needs a Vault and its passphrase file; folder input does not.',
      'bridge.to.help': 'Both folder input and .ctar input need at least one recipient public-key file.',
      'bridge.vault.help': 'Required for .ctar input only; it must be a Vault that can open that archive.',
      'bridge.passphrase.help': 'Required for .ctar input only; the GUI never prompts for a passphrase in the terminal.',
      'bridge.out.label': 'Output .portable.zip file',
      'bridge.out.placeholder': 'Full path for the output .portable.zip file',
      'bridge.out.help': 'Must end in .zip. A .ctkey with the same basename is created in the same folder. Neither file may already exist.',
      'action.export': 'Export portable copy',
      'key.heading': 'Bridge Key / compatibility password',
      'key.lead': 'Unlock a .ctkey capsule with your Vault and inspect the verification summary. Verification is the default and never shows the key; only “Reveal key…” followed by a second confirmation shows the 64-character hexadecimal Bridge Key.',
      'key.ctkey.label': '.ctkey capsule file',
      'key.ctkey.placeholder': 'Full path to the .ctkey capsule file',
      'key.ctkey.help': 'Produced by the portable export. It is not an archive and cannot be extracted.',
      'key.portable.label': 'Matching .portable.zip (optional)',
      'key.portable.placeholder': 'Full path to the matching .portable.zip (optional)',
      'key.portable.help': 'When supplied, the ZIP layout and manifest are checked read-only.',
      'key.vault.label': 'Vault file',
      'key.vault.placeholder': 'Full path to the Vault file',
      'key.vault.help': 'Must be a local Vault that can open this .ctkey.',
      'key.passphrase.label': 'Vault passphrase file',
      'key.passphrase.placeholder': 'Full path to the Vault passphrase file',
      'key.passphrase.help': 'Required in this GUI; it is the Vault passphrase file, not the Bridge Key.',
      'action.verify': 'Verify only',
      'action.reveal': 'Reveal key…',
      'key.panel.title': 'Bridge Key — handle with care',
      'key.label': 'Bridge Key (read-only)',
      'key.panel.note': "The key lives in this tab's memory only and is cleared when you switch tabs, clear the form or leave the page. After copying, the clipboard is shared with the operating system and other apps; this page does not clear it automatically.",
      'action.copy': 'Copy',
      'action.hide': 'Hide & clear',
      'confirm.reveal': 'Revealing the Bridge Key shows the 64-character hexadecimal secret on this screen. Make sure nobody is watching and that screen sharing or recording is off. Continue?',
      'footer.native': 'Native .ctar uses Cantong-S (A2-S) encryption and authentication.',
      'footer.portable': 'Only .portable.zip is a WinRAR-compatible downgraded copy protected by WinZip AES-256 AE-2 and a Bridge Key; it is not as secure as .ctar.',
      'footer.proto': 'Experimental prototype: not externally security-audited and not tested on real UOS hardware. The UI is served on the loopback interface only; press Ctrl+C in the terminal to stop it.',
      'footer.protoDesktop': 'Experimental prototype: not externally security-audited and not tested on real UOS hardware. The UI is served on the loopback interface only; close this window to exit.',
      'footer.versionPrefix': 'Version',
      'browse.title.file': 'Choose a file',
      'browse.title.dir': 'Choose a folder',
      'browse.title.save': 'Choose an output location',
      'browse.title.any': 'Choose a file or folder',
      'browse.path.label': 'Current path',
      'browse.go': 'Go',
      'browse.up': 'Up',
      'browse.closeAria': 'Close',
      'browse.cancel': 'Cancel',
      'browse.selectDir': 'Use this folder',
      'browse.loading': 'Loading folder…',
      'browse.empty': 'Nothing selectable in this folder.',
      'browse.truncated': 'Too many entries; only the first 2,000 are shown. Type a path instead.',
      'browse.listAria': 'Folder contents',
      'browse.rootsLabel': 'Places:',
      'browse.dirTag': 'Folder',
      'browse.fileTag': 'File',
      'browse.error': 'Could not read the folder:',
      'status.working': 'Working…',
      'status.success': 'Success',
      'status.failed': 'Failed',
      'status.exitCode': 'Exit code',
      'status.busy': 'Another operation is already running. Please try again shortly.',
      'status.unauthorized': 'The session token is missing or invalid. Reopen this page with the full address printed in the terminal at startup.',
      'status.badResponse': 'Could not read the server response.',
      'status.badRequest': 'The request was rejected as invalid.',
      'status.required': 'Please fill in all required fields.',
      'status.disconnected': 'The local CTZIP service could not be reached. Check that ctzip gui is still running.',
      'recipients.required': 'Enter at least one recipient public-key file.',
      'passphrase.required': 'A Vault passphrase file is required whenever a Vault is used. The graphical interface never prompts for a passphrase in the terminal.',
      'result.pack': 'Created the .ctar archive:',
      'result.extract': 'Extracted into the new folder:',
      'result.export': 'Exported the portable copy:',
      'result.exportKey': 'Matching capsule:',
      'result.verify': 'Verification complete.',
      'result.reveal': 'Unlocked. The Bridge Key is shown in the read-only field below.',
      'result.keyCleared': 'The Bridge Key was cleared from the page.',
      'result.details': 'Detailed output',
      'exit.0': 'Success',
      'exit.2': 'Usage or argument error',
      'exit.3': 'Authentication failed (Vault, passphrase or key check)',
      'exit.4': 'Invalid format or unsupported feature',
      'exit.5': 'Read/write or I/O error',
      'exit.6': 'Policy rejection (unsafe path, conflict, existing output or manifest mismatch)',
      'exit.7': 'Resource limit exceeded or server busy',
      'exit.8': 'Internal error',
      'exit.unknown': 'Unclassified error',
      'copy.done': "Copied to the clipboard. The clipboard is outside this page's control; clear it when you are finished.",
      'copy.failed': 'Copy failed. Select the text in the read-only field and copy it manually.'
    }
  };

  var PANELS = ['create', 'extract', 'bridge', 'key', 'lens'];
  var TABS = ['create', 'extract', 'bridge', 'key', 'lens'];

  var state = {
    token: null,
    desktop: false,
    lang: 'zh',
    hasStoredLang: false,
    info: null,
    activeTab: 'create',
    busyForm: null,
    busyButton: null,
    disabledSnapshot: null,
    pendingUnlockOp: 'verify',
    revealedKey: null,
    copyStatus: null,
    statuses: { create: null, extract: null, bridge: null, key: null, lens: null },
    bootKey: null,
    browse: null
  };

  function $(id) { return document.getElementById(id); }

  function elem(tag, className, text) {
    var e = document.createElement(tag);
    if (className) e.className = className;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }

  function hasKey(key) {
    return Object.prototype.hasOwnProperty.call(I18N.zh, key) || Object.prototype.hasOwnProperty.call(I18N.en, key);
  }

  function t(key) {
    var dict = I18N[state.lang] || I18N.zh;
    if (Object.prototype.hasOwnProperty.call(dict, key)) return dict[key];
    if (Object.prototype.hasOwnProperty.call(I18N.zh, key)) return I18N.zh[key];
    return key;
  }

  // ------------------------------------------------------------------ API

  function api(method, path, body) {
    var opts = {
      method: method,
      headers: { 'X-CTZIP-Token': state.token },
      cache: 'no-store',
      credentials: 'same-origin'
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        try { data = JSON.parse(text); } catch (err) { data = null; }
        if (!data || typeof data !== 'object') data = { ok: false, code: null, error_key: 'status.badResponse', message: '' };
        return data;
      });
    });
  }

  // ------------------------------------------------------------------ language

  function setLang(lang) {
    if (lang !== 'zh' && lang !== 'en') return;
    state.lang = lang;
    state.hasStoredLang = true;
    try { window.localStorage.setItem('ctzip.lang', lang); } catch (err) { /* storage may be disabled */ }
    applyLang();
  }

  function applyLang() {
    document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
    var i;
    var nodes = document.querySelectorAll('[data-i18n]');
    for (i = 0; i < nodes.length; i++) nodes[i].textContent = t(nodes[i].getAttribute('data-i18n'));
    if (state.desktop) {
      var footerProto = document.querySelector('[data-i18n="footer.proto"]');
      if (footerProto) footerProto.textContent = t('footer.protoDesktop');
    }
    nodes = document.querySelectorAll('[data-i18n-placeholder]');
    for (i = 0; i < nodes.length; i++) nodes[i].setAttribute('placeholder', t(nodes[i].getAttribute('data-i18n-placeholder')));
    nodes = document.querySelectorAll('[data-i18n-aria-label]');
    for (i = 0; i < nodes.length; i++) nodes[i].setAttribute('aria-label', t(nodes[i].getAttribute('data-i18n-aria-label')));
    nodes = document.querySelectorAll('.lang-btn');
    for (i = 0; i < nodes.length; i++) nodes[i].setAttribute('aria-pressed', nodes[i].getAttribute('data-lang') === state.lang ? 'true' : 'false');
    syncBridgeKindUI(false);
    syncLensModeUI();
    renderAllStatuses();
    renderCopyStatus();
    if (state.bootKey) $('boot-message').textContent = t(state.bootKey);
    if (state.busyButton) {
      var lbl = state.busyButton.querySelector('.btn-label');
      if (lbl) lbl.textContent = t('status.working');
    }
    if (state.browse) {
      $('browser-title').textContent = t(state.browse.titleKey);
      if (!$('browser-loading').hidden) $('browser-loading').textContent = t('browse.loading');
      if (state.browse.current) renderBrowse();
    }
  }

  function showBoot(key) {
    state.bootKey = key;
    $('boot-message').textContent = t(key);
    $('boot-screen').hidden = false;
    $('main').hidden = true;
  }

  // ------------------------------------------------------------------ status rendering

  function exitDescription(code) {
    if (typeof code !== 'number') return '';
    var key = 'exit.' + code;
    return hasKey(key) ? t(key) : t('exit.unknown');
  }

  function addResultLine(box, label, value) {
    var p = elem('p', 'status-line');
    p.appendChild(elem('span', '', label + ' '));
    p.appendChild(elem('code', 'path', value));
    box.appendChild(p);
  }

  function renderStatusBox(name) {
    var box = document.querySelector('[data-status="' + name + '"]');
    if (!box) return;
    var st = state.statuses[name];
    box.textContent = '';
    box.className = 'status';
    box.removeAttribute('aria-busy');
    if (!st) { box.hidden = true; return; }
    box.hidden = false;
    if (st.kind === 'working') {
      box.classList.add('is-busy');
      box.setAttribute('aria-busy', 'true');
      var wt = elem('div', 'status-title');
      wt.appendChild(elem('span', 'spinner'));
      wt.appendChild(elem('span', '', t('status.working')));
      box.appendChild(wt);
      return;
    }
    if (st.kind === 'error') {
      box.classList.add('is-error');
      var title = t('status.failed');
      if (typeof st.code === 'number') title += ' · ' + t('status.exitCode') + ' ' + st.code;
      box.appendChild(elem('div', 'status-title', title));
      var detail = '';
      if (st.errorKey && hasKey(st.errorKey)) {
        detail = t(st.errorKey);
      } else if (st.message) {
        detail = st.message;
      } else if (typeof st.code === 'number') {
        detail = exitDescription(st.code) || t('status.badResponse');
      } else {
        detail = t('status.badResponse');
      }
      box.appendChild(elem('p', 'status-line', detail));
      if (!st.errorKey && st.message && typeof st.code === 'number') {
        var desc = exitDescription(st.code);
        if (desc) box.appendChild(elem('p', 'status-line status-desc', desc));
      }
      return;
    }
    // success
    box.classList.add('is-success');
    box.appendChild(elem('div', 'status-title', t('status.success') + ' · ' + t('status.exitCode') + ' 0'));
    var data = st.data || {};
    if (st.action === 'lens') {
      // The full Lens result is rendered in the dedicated read-only area.
    } else if (st.action === 'pack' && data.out) {
      addResultLine(box, t('result.pack'), data.out);
    } else if (st.action === 'extract' && data.out) {
      addResultLine(box, t('result.extract'), data.out);
    } else if (st.action === 'export_portable') {
      if (data.out) addResultLine(box, t('result.export'), data.out);
      if (data.ctkey) addResultLine(box, t('result.exportKey'), data.ctkey);
    } else if (st.action === 'unlock' && data.revealed) {
      box.appendChild(elem('p', 'status-line', t('result.reveal')));
    } else if (st.action === 'unlock') {
      box.appendChild(elem('p', 'status-line', t('result.verify')));
    } else if (st.action === 'unlock-cleared') {
      box.appendChild(elem('p', 'status-line', t('result.keyCleared')));
    }
    if (data.output && st.action !== 'lens') {
      var details = elem('details', 'details');
      if (st.action === 'unlock' && !data.revealed) details.open = true;
      details.appendChild(elem('summary', '', t('result.details')));
      details.appendChild(elem('pre', '', data.output));
      box.appendChild(details);
    }
  }

  function renderStatus(name) {
    renderStatusBox(name);
    if (name === 'lens') renderLensResult();
  }

  // The Lens result area is read-only. On success it shows the captured
  // stdout (plus any Lens stderr hint). On failure it shows a localized title
  // with the exit code, the server/diagnostic message and the exit-code
  // description. It is rebuilt from state so a language switch retranslates
  // the title/notice without losing the result.
  function renderLensResult() {
    var area = $('lens-result');
    if (!area) return;
    var st = state.statuses.lens;
    var text = '';
    if (st && st.kind === 'success' && st.action === 'lens') {
      var data = st.data || {};
      if (typeof data.output === 'string') text = data.output;
      if (text === '') text = t('lens.empty');
      if (data.output_truncated) text += '\n\n' + t('lens.truncated');
    } else if (st && st.kind === 'error') {
      var lines = [];
      var title = t('status.failed');
      if (typeof st.code === 'number') title += ' · ' + t('status.exitCode') + ' ' + st.code;
      lines.push(title);
      var detail = '';
      if (st.errorKey && hasKey(st.errorKey)) {
        detail = t(st.errorKey);
      } else if (st.message) {
        detail = st.message;
      } else if (typeof st.code === 'number') {
        detail = exitDescription(st.code) || t('status.badResponse');
      } else {
        detail = t('status.badResponse');
      }
      if (detail) lines.push(detail);
      if (!st.errorKey && st.message && typeof st.code === 'number') {
        var desc = exitDescription(st.code);
        if (desc) lines.push(desc);
      }
      if (typeof st.output === 'string' && st.output) lines.push('', st.output);
      text = lines.join('\n');
    }
    area.value = text;
  }

  function renderAllStatuses() {
    for (var i = 0; i < PANELS.length; i++) renderStatus(PANELS[i]);
  }

  function toErrorStatus(data) {
    if (!data || typeof data !== 'object') {
      return { kind: 'error', code: null, errorKey: 'status.badResponse', message: '' };
    }
    return {
      kind: 'error',
      code: (typeof data.code === 'number' ? data.code : null),
      errorKey: (typeof data.error_key === 'string' ? data.error_key : ''),
      message: (typeof data.message === 'string' ? data.message : '')
    };
  }

  // ------------------------------------------------------------------ Bridge Key memory

  function renderCopyStatus() {
    var el = $('key-copy-status');
    if (!el) return;
    if (!state.copyStatus) { el.hidden = true; el.textContent = ''; return; }
    el.hidden = false;
    el.textContent = t(state.copyStatus === 'done' ? 'copy.done' : 'copy.failed');
  }

  function clearKey(feedback) {
    var field = $('key-value');
    var had = state.revealedKey !== null || (field && field.value !== '');
    state.revealedKey = null;
    if (field) field.value = '';
    $('key-panel').hidden = true;
    state.copyStatus = null;
    renderCopyStatus();
    if (feedback && had) {
      var st = state.statuses.key;
      if (st && st.kind === 'success' && st.action === 'unlock' && st.data && st.data.revealed) {
        state.statuses.key = { kind: 'success', action: 'unlock-cleared', data: {} };
        renderStatus('key');
      }
    }
  }

  function showKey(key) {
    if (typeof key !== 'string' || !/^[0-9a-f]{64}$/.test(key)) return;
    state.revealedKey = key;
    state.copyStatus = null;
    renderCopyStatus();
    $('key-value').value = key;
    $('key-panel').hidden = false;
  }

  async function copyKey() {
    var field = $('key-value');
    var value = field.value;
    if (!value) return;
    var ok = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(value);
        ok = true;
      }
    } catch (err) { ok = false; }
    if (!ok) {
      try {
        field.focus();
        field.select();
        field.setSelectionRange(0, field.value.length);
        ok = document.execCommand('copy');
      } catch (err2) { ok = false; }
      try { field.setSelectionRange(0, 0); field.blur(); } catch (err3) { /* ignore */ }
    }
    state.copyStatus = ok ? 'done' : 'failed';
    renderCopyStatus();
  }

  // ------------------------------------------------------------------ tabs

  function activateTab(name) {
    if (TABS.indexOf(name) < 0) return;
    if (state.activeTab === name) return;
    var prev = state.activeTab;
    state.activeTab = name;
    if (prev === 'key') clearKey(true);
    var tabs = document.querySelectorAll('[role="tab"][data-tab]');
    for (var i = 0; i < tabs.length; i++) {
      var on = tabs[i].getAttribute('data-tab') === name;
      tabs[i].setAttribute('aria-selected', on ? 'true' : 'false');
      tabs[i].tabIndex = on ? 0 : -1;
      var panel = $('panel-' + tabs[i].getAttribute('data-tab'));
      if (panel) panel.hidden = !on;
    }
  }

  // ------------------------------------------------------------------ small helpers

  function panelOf(form) {
    var panel = form.closest ? form.closest('[data-panel]') : null;
    return panel ? panel.getAttribute('data-panel') : '';
  }

  function trimVal(id) {
    var el = $(id);
    return el ? el.value.trim() : '';
  }

  function splitRecipients(text) {
    return text.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(function (s) { return s.length > 0; });
  }

  function requireFields(form) {
    var controls = form.querySelectorAll('[required]');
    var firstInvalid = null;
    for (var i = 0; i < controls.length; i++) {
      var el = controls[i];
      el.removeAttribute('aria-invalid');
      if (el.disabled) continue;
      if (el.value.trim() === '') {
        el.setAttribute('aria-invalid', 'true');
        if (!firstInvalid) firstInvalid = el;
      }
    }
    if (firstInvalid) {
      firstInvalid.focus();
      return false;
    }
    return true;
  }

  function requiredError(panel) {
    state.statuses[panel] = { kind: 'error', code: 2, errorKey: 'status.required', message: '' };
    renderStatus(panel);
    return null;
  }

  function validationError(panel, key, code, focusId) {
    state.statuses[panel] = { kind: 'error', code: code, errorKey: key, message: '' };
    renderStatus(panel);
    if (focusId) { var el = $(focusId); if (el) el.focus(); }
    return null;
  }

  function applyDefaults() {
    if (!state.info || !state.info.cwd) return;
    var els = document.querySelectorAll('[data-default="cwd"]');
    for (var i = 0; i < els.length; i++) {
      if (els[i].value.trim() === '') els[i].value = state.info.cwd;
    }
  }

  function currentBridgeKind() {
    var radios = document.querySelectorAll('input[name="input_kind"]');
    for (var i = 0; i < radios.length; i++) if (radios[i].checked) return radios[i].value;
    return 'dir';
  }

  // Updates labels, the browser mode and the visibility/disabled state of the
  // .ctar-only fields. While an operation is running, disabled state is owned by
  // the busy snapshot instead.
  function syncBridgeKindUI(clearPath) {
    var kind = currentBridgeKind();
    var ctar = kind === 'ctar';
    var label = $('bridge-input-label');
    var input = $('bridge-input');
    var browse = $('bridge-input-browse');
    if (label) {
      label.setAttribute('data-i18n', ctar ? 'bridge.input.ctar.label' : 'bridge.input.dir.label');
      label.textContent = t(ctar ? 'bridge.input.ctar.label' : 'bridge.input.dir.label');
    }
    if (input) {
      input.setAttribute('data-i18n-placeholder', ctar ? 'bridge.input.placeholder.ctar' : 'bridge.input.placeholder.dir');
      input.setAttribute('placeholder', t(ctar ? 'bridge.input.placeholder.ctar' : 'bridge.input.placeholder.dir'));
    }
    if (browse) {
      browse.setAttribute('data-browse-kind', ctar ? 'file' : 'dir');
      browse.setAttribute('data-browse-mode', ctar ? 'file' : 'dir');
    }
    var blocks = document.querySelectorAll('[data-export-ctar]');
    for (var i = 0; i < blocks.length; i++) {
      blocks[i].hidden = !ctar;
      var fields = blocks[i].querySelectorAll('input, button, select, textarea');
      for (var j = 0; j < fields.length; j++) {
        if (!state.busyForm) fields[j].disabled = !ctar;
      }
    }
    if (clearPath && input) input.value = '';
  }

  function currentLensMode() {
    var sel = $('lens-mode');
    var v = sel ? sel.value : 'search';
    if (v !== 'list' && v !== 'show') v = 'search';
    return v;
  }

  // Enables only the fields used by the selected Lens mode. Common fields
  // (archive, Vault, passphrase file, mode) and the clear button stay enabled.
  // While an operation is running, disabled state is owned by setBusy's
  // snapshot and this function leaves every control alone.
  function syncLensModeUI() {
    var mode = currentLensMode();
    var groups = document.querySelectorAll('[data-lens-field]');
    for (var i = 0; i < groups.length; i++) {
      var on = groups[i].getAttribute('data-lens-field') === mode;
      var controls = groups[i].querySelectorAll('input, select, textarea');
      for (var j = 0; j < controls.length; j++) {
        if (!state.busyForm) controls[j].disabled = !on;
      }
    }
    var label = document.querySelector('#lens-form .btn-label');
    if (label) {
      var key = 'lens.run.' + mode;
      label.setAttribute('data-i18n', key);
      label.textContent = t(key);
    }
  }

  function setBusy(form, btn, on) {
    if (on) {
      state.busyForm = form;
      state.busyButton = btn || null;
      state.disabledSnapshot = [];
      var elements = form.elements;
      for (var i = 0; i < elements.length; i++) {
        state.disabledSnapshot.push([elements[i], elements[i].disabled]);
        elements[i].disabled = true;
      }
      if (btn) {
        btn.classList.add('is-busy');
        var sp = btn.querySelector('.spinner');
        if (sp) sp.hidden = false;
      }
      applyLang();
    } else {
      var snap = state.disabledSnapshot || [];
      for (var k = 0; k < snap.length; k++) snap[k][0].disabled = snap[k][1];
      state.disabledSnapshot = null;
      var busyBtn = state.busyButton;
      if (busyBtn) {
        busyBtn.classList.remove('is-busy');
        var sp2 = busyBtn.querySelector('.spinner');
        if (sp2) sp2.hidden = true;
      }
      state.busyForm = null;
      state.busyButton = null;
      applyLang();
      if (btn) { try { btn.focus({ preventScroll: true }); } catch (err) { /* older browsers */ } }
    }
  }

  // ------------------------------------------------------------------ payload builders

  function buildCreatePayload() {
    var form = $('create-form');
    if (!requireFields(form)) return requiredError('create');
    var to = splitRecipients($('create-to').value);
    if (to.length === 0) return validationError('create', 'recipients.required', 2, 'create-to');
    return {
      action: 'pack',
      input_dir: trimVal('create-input'),
      to: to,
      out: trimVal('create-out'),
      profile: $('create-profile').value
    };
  }

  function buildExtractPayload() {
    var form = $('extract-form');
    if (!requireFields(form)) return requiredError('extract');
    var vault = trimVal('extract-vault');
    var pass = trimVal('extract-passphrase');
    if (vault && !pass) return validationError('extract', 'passphrase.required', 2, 'extract-passphrase');
    var p = { action: 'extract', archive: trimVal('extract-archive'), out: trimVal('extract-out') };
    if (vault) p.vault = vault;
    if (pass) p.passphrase_file = pass;
    var password = trimVal('extract-password');
    if (password) p.password_file = password;
    var maxOut = trimVal('extract-max');
    if (maxOut) p.max_output = maxOut;
    return p;
  }

  function buildExportPayload() {
    var form = $('bridge-form');
    if (!requireFields(form)) return requiredError('bridge');
    var to = splitRecipients($('bridge-to').value);
    if (to.length === 0) return validationError('bridge', 'recipients.required', 2, 'bridge-to');
    var p = { action: 'export_portable', to: to, out_zip: trimVal('bridge-out') };
    if (currentBridgeKind() === 'ctar') {
      p.input_ctar = trimVal('bridge-input');
      p.vault = trimVal('bridge-vault');
      p.passphrase_file = trimVal('bridge-passphrase');
    } else {
      p.input_dir = trimVal('bridge-input');
    }
    return p;
  }

  function buildUnlockPayload(op) {
    var form = $('key-form');
    if (!requireFields(form)) return requiredError('key');
    var p = {
      action: 'unlock',
      ctkey: trimVal('key-ctkey'),
      vault: trimVal('key-vault'),
      passphrase_file: trimVal('key-passphrase'),
      reveal: op === 'reveal'
    };
    var portable = trimVal('key-portable');
    if (portable) p.portable = portable;
    return p;
  }

  function buildLensPayload() {
    var form = $('lens-form');
    if (!requireFields(form)) return requiredError('lens');
    var mode = $('lens-mode').value;
    if (mode !== 'search' && mode !== 'list' && mode !== 'show') {
      return validationError('lens', 'lens.mode', 2, 'lens-mode');
    }
    var archive = trimVal('lens-archive');
    if (!/\.ctar$/i.test(archive)) {
      return validationError('lens', 'lens.archive.ext', 2, 'lens-archive');
    }
    var p = {
      action: 'lens',
      lens_mode: mode,
      archive: archive,
      vault: trimVal('lens-vault'),
      passphrase_file: trimVal('lens-passphrase')
    };
    if (mode === 'search') {
      // The query is sent as typed (not trimmed): leading/trailing spaces and
      // values that look like flags are part of the search text.
      p.query = $('lens-query').value;
      if ($('lens-regex').checked) p.regex = true;
      if ($('lens-case').checked) p.case_sensitive = true;
      var maxHits = trimVal('lens-max-hits');
      if (maxHits !== '') {
        if (!/^[0-9]+$/.test(maxHits) || Number(maxHits) > 1000000) {
          return validationError('lens', 'lens.maxhits', 2, 'lens-max-hits');
        }
        p.max_hits = maxHits;
      }
    } else if (mode === 'show') {
      p.lens_path = trimVal('lens-path');
    }
    return p;
  }

  async function submitForm(form, panel, action, payload, submitBtn) {
    if (state.busyForm) return;
    if (action === 'unlock') clearKey(false);
    setBusy(form, submitBtn, true);
    state.statuses[panel] = { kind: 'working' };
    renderStatus(panel);
    var data = null;
    try {
      data = await api('POST', '/api/run', payload);
    } catch (err) {
      data = null;
    }
    if (data && data.ok) {
      if (action === 'unlock' && data.revealed === true) {
        if (typeof data.key === 'string' && /^[0-9a-f]{64}$/.test(data.key)) {
          // Keep a copy of the status without the key so clearing really drops it.
          var safe = {};
          for (var k in data) { if (Object.prototype.hasOwnProperty.call(data, k) && k !== 'key') safe[k] = data[k]; }
          state.statuses[panel] = { kind: 'success', action: action, data: safe };
          showKey(data.key);
        } else {
          state.statuses[panel] = { kind: 'error', code: null, errorKey: 'status.badResponse', message: '' };
        }
      } else {
        state.statuses[panel] = { kind: 'success', action: action, data: data };
      }
    } else {
      state.statuses[panel] = toErrorStatus(data);
      if (action === 'unlock') clearKey(false);
    }
    setBusy(form, null, false, submitBtn);
    renderStatus(panel);
  }

  function handleClear(form) {
    if (state.busyForm) return;
    var panel = panelOf(form);
    form.reset();
    applyDefaults();
    if (panel === 'bridge') syncBridgeKindUI(false);
    if (panel === 'lens') syncLensModeUI();
    if (panel === 'key') clearKey(true);
    var controls = form.querySelectorAll('[aria-invalid]');
    for (var i = 0; i < controls.length; i++) controls[i].removeAttribute('aria-invalid');
    state.statuses[panel] = null;
    renderStatus(panel);
    var first = form.querySelector('input:not([type="radio"]):not([disabled]), textarea:not([disabled]), select:not([disabled])');
    if (first) first.focus();
  }

  // ------------------------------------------------------------------ file browser modal

  function apiModeForKind(kind) {
    if (kind === 'dir' || kind === 'save') return 'dir';
    if (kind === 'any') return 'any';
    return 'file';
  }

  function titleKeyForKind(kind) {
    if (kind === 'dir') return 'browse.title.dir';
    if (kind === 'save') return 'browse.title.save';
    if (kind === 'any') return 'browse.title.any';
    return 'browse.title.file';
  }

  function parentDirOf(value) {
    var v = (value || '').trim();
    if (!v) return '';
    var last = Math.max(v.lastIndexOf('/'), v.lastIndexOf('\\'));
    if (last < 0) return '';
    var parent;
    if (last === 0) parent = v.slice(0, 1);
    else if (last === 2 && /^[A-Za-z]:/.test(v)) parent = v.slice(0, 3);
    else parent = v.slice(0, last);
    if (/^[A-Za-z]:[\\/]/.test(parent) || parent.charAt(0) === '/' || parent.indexOf('\\\\') === 0) {
      if (parent.length === 2 && parent.charAt(1) === ':') parent += (state.info && state.info.separator ? state.info.separator : '\\');
      return parent;
    }
    return '';
  }

  function saveFileName(target) {
    var v = target.value.trim();
    if (v) {
      var last = Math.max(v.lastIndexOf('/'), v.lastIndexOf('\\'));
      var base = last >= 0 ? v.slice(last + 1) : v;
      if (base && base !== '.' && base !== '..' && !/[\\/]$/.test(v)) return base;
    }
    var fallback = target.getAttribute('data-default-name');
    return fallback || 'output';
  }

  function joinPath(dir, name) {
    if (dir.charAt(dir.length - 1) === '/' || dir.charAt(dir.length - 1) === '\\') return dir + name;
    var sep = (state.info && state.info.separator) ? state.info.separator : '/';
    return dir + sep + name;
  }

  function formatBytes(n) {
    if (typeof n !== 'number' || n < 0) return '';
    if (n < 1024) return n + ' B';
    var units = ['KiB', 'MiB', 'GiB', 'TiB'];
    var v = n;
    var i = -1;
    do { v = v / 1024; i++; } while (v >= 1024 && i < units.length - 1);
    return (v >= 10 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[i];
  }

  function openBrowser(btn) {
    if (state.busyForm) return;
    var targetId = btn.getAttribute('data-browse');
    var target = $(targetId);
    if (!target) return;
    var kind = btn.getAttribute('data-browse-kind') || 'file';
    var apiMode = btn.getAttribute('data-browse-mode') || apiModeForKind(kind);
    var value = target.value.trim();
    var cwd = (state.info && (state.info.cwd || state.info.home)) ? (state.info.cwd || state.info.home) : '';
    var start = cwd;
    if (kind === 'save') {
      start = parentDirOf(value) || cwd;
    } else if ((kind === 'dir' || kind === 'file' || kind === 'any') && value) {
      start = value;
    }
    var ctx = {
      targetId: targetId,
      kind: kind,
      apiMode: apiMode,
      titleKey: titleKeyForKind(kind),
      current: '', parent: '', roots: [], entries: [], truncated: false,
      returnFocus: btn, loadingSeq: 0
    };
    state.browse = ctx;
    $('browser-title').textContent = t(ctx.titleKey);
    $('browser-error').hidden = true;
    $('browser-error').textContent = '';
    $('browser-list').textContent = '';
    $('browser-empty').hidden = true;
    $('browser-truncated').hidden = true;
    $('browser-loading').hidden = false;
    $('browser-loading').textContent = t('browse.loading');
    $('browser-path').value = start;
    $('browser-select').hidden = (kind === 'file' || kind === 'append');
    $('browser-select').disabled = true;
    $('browser-up').disabled = true;
    $('browser-roots').textContent = '';
    $('browser-modal').hidden = false;
    document.body.classList.add('modal-open');
    var main = $('main');
    if (main) main.inert = true;
    $('browser-path').focus();
    loadBrowse(start, true);
  }

  function loadBrowse(path, allowFallbackToCwd) {
    var ctx = state.browse;
    if (!ctx) return;
    var wanted = (path || '').trim();
    if (!wanted) { showBrowseError(null, true); return; }
    var seq = ++ctx.loadingSeq;
    $('browser-loading').hidden = false;
    $('browser-loading').textContent = t('browse.loading');
    $('browser-error').hidden = true;
    $('browser-list').textContent = '';
    $('browser-empty').hidden = true;
    $('browser-truncated').hidden = true;
    $('browser-select').disabled = true;
    api('GET', '/api/browse?mode=' + encodeURIComponent(ctx.apiMode) + '&path=' + encodeURIComponent(wanted)).then(function (data) {
      if (state.browse !== ctx || seq !== ctx.loadingSeq) return;
      $('browser-loading').hidden = true;
      if (data && data.ok) {
        ctx.current = data.path || '';
        ctx.parent = data.parent || '';
        ctx.roots = data.roots || [];
        ctx.entries = data.entries || [];
        ctx.truncated = !!data.truncated;
        $('browser-path').value = ctx.current;
        $('browser-up').disabled = !ctx.parent;
        renderBrowse();
        var active = document.activeElement;
        if (!active || active === document.body || !$('browser-modal').contains(active)) $('browser-path').focus();
        return;
      }
      var cwd = state.info && state.info.cwd ? state.info.cwd : '';
      if (allowFallbackToCwd && cwd && wanted !== cwd) { loadBrowse(cwd, false); return; }
      ctx.current = '';
      ctx.entries = [];
      ctx.parent = '';
      ctx.truncated = false;
      $('browser-up').disabled = true;
      showBrowseError(data, false);
    }).catch(function () {
      if (state.browse !== ctx || seq !== ctx.loadingSeq) return;
      $('browser-loading').hidden = true;
      var cwd = state.info && state.info.cwd ? state.info.cwd : '';
      if (allowFallbackToCwd && cwd && wanted !== cwd) { loadBrowse(cwd, false); return; }
      ctx.current = '';
      ctx.entries = [];
      ctx.parent = '';
      $('browser-up').disabled = true;
      showBrowseError(null, false);
    });
  }

  function showBrowseError(data, emptyPath) {
    var msg = '';
    if (emptyPath) {
      msg = t('browse.error') + ' ' + t('browse.empty');
    } else if (data && typeof data.error_key === 'string' && hasKey(data.error_key)) {
      msg = t(data.error_key);
    } else if (data && typeof data.message === 'string' && data.message) {
      msg = t('browse.error') + ' ' + data.message;
    } else {
      msg = t('status.disconnected');
    }
    $('browser-loading').hidden = true;
    var e = $('browser-error');
    e.textContent = msg;
    e.hidden = false;
    $('browser-list').textContent = '';
    $('browser-empty').hidden = true;
    $('browser-truncated').hidden = true;
    $('browser-select').disabled = true;
  }

  function renderBrowse() {
    var ctx = state.browse;
    if (!ctx) return;
    // roots
    var roots = $('browser-roots');
    roots.textContent = '';
    if (ctx.roots.length) {
      roots.appendChild(elem('span', 'roots-label', t('browse.rootsLabel')));
      for (var r = 0; r < ctx.roots.length; r++) {
        (function (root) {
          var rb = elem('button', 'root-btn', root);
          rb.type = 'button';
          rb.addEventListener('click', function () { loadBrowse(root, false); });
          roots.appendChild(rb);
        })(ctx.roots[r]);
      }
    }
    // entries
    var list = $('browser-list');
    list.textContent = '';
    for (var i = 0; i < ctx.entries.length; i++) {
      (function (en) {
        var li = document.createElement('li');
        var b = elem('button', 'browser-entry');
        b.type = 'button';
        b.appendChild(elem('span', 'entry-tag', en.is_dir ? t('browse.dirTag') : t('browse.fileTag')));
        b.appendChild(elem('span', 'entry-name', en.name + (en.is_dir ? '/' : '')));
        if (en.is_file) b.appendChild(elem('span', 'entry-size', formatBytes(en.size)));
        b.setAttribute('title', en.path);
        b.addEventListener('click', function () {
          if (en.is_dir) loadBrowse(en.path, false);
          else chooseBrowsePath(en.path);
        });
        li.appendChild(b);
        list.appendChild(li);
      })(ctx.entries[i]);
    }
    $('browser-empty').hidden = !(ctx.current && ctx.entries.length === 0);
    $('browser-truncated').hidden = !ctx.truncated;
    $('browser-select').disabled = !ctx.current;
  }

  function chooseBrowsePath(path) {
    var ctx = state.browse;
    if (!ctx) return;
    var target = $(ctx.targetId);
    if (!target) { closeBrowser(); return; }
    if (ctx.kind === 'save') {
      target.value = joinPath(path, saveFileName(target));
    } else if (ctx.kind === 'append') {
      var cur = target.value.trim();
      if (cur === '') {
        target.value = path;
      } else {
        var existing = splitRecipients(target.value);
        if (existing.indexOf(path) < 0) target.value = cur + '\n' + path;
      }
    } else {
      target.value = path;
    }
    try { target.dispatchEvent(new Event('input', { bubbles: true })); } catch (err) { /* older browsers */ }
    closeBrowser();
    target.focus();
  }

  function closeBrowser() {
    var ctx = state.browse;
    if (!ctx) return;
    state.browse = null;
    $('browser-modal').hidden = true;
    document.body.classList.remove('modal-open');
    var main = $('main');
    if (main) main.inert = false;
    if (ctx.returnFocus && typeof ctx.returnFocus.focus === 'function') ctx.returnFocus.focus();
  }

  // ------------------------------------------------------------------ wiring

  function onTabKeydown(e) {
    var tabs = document.querySelectorAll('[role="tab"][data-tab]');
    var cur = -1;
    for (var i = 0; i < tabs.length; i++) if (tabs[i] === document.activeElement) cur = i;
    if (cur < 0) return;
    var next = cur;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (cur + 1) % tabs.length;
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (cur - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    else return;
    e.preventDefault();
    tabs[next].focus();
    activateTab(tabs[next].getAttribute('data-tab'));
  }

  function submitWith(form, panel, action, builder) {
    if (state.busyForm) return;
    var payload = builder();
    if (!payload) return;
    var btn = form.querySelector('button[type="submit"]');
    submitForm(form, panel, action, payload, btn);
  }

  function bindEvents() {
    var i;
    // language switch
    var langBtns = document.querySelectorAll('.lang-btn');
    for (i = 0; i < langBtns.length; i++) {
      (function (b) { b.addEventListener('click', function () { setLang(b.getAttribute('data-lang')); }); })(langBtns[i]);
    }
    // tabs
    var tabButtons = document.querySelectorAll('[role="tab"][data-tab]');
    for (i = 0; i < tabButtons.length; i++) {
      (function (tb) {
        tb.addEventListener('click', function () { activateTab(tb.getAttribute('data-tab')); });
        tb.addEventListener('keydown', onTabKeydown);
      })(tabButtons[i]);
    }
    // forms
    $('create-form').addEventListener('submit', function (e) {
      e.preventDefault();
      submitWith($('create-form'), 'create', 'pack', buildCreatePayload);
    });
    $('extract-form').addEventListener('submit', function (e) {
      e.preventDefault();
      submitWith($('extract-form'), 'extract', 'extract', buildExtractPayload);
    });
    $('bridge-form').addEventListener('submit', function (e) {
      e.preventDefault();
      submitWith($('bridge-form'), 'bridge', 'export_portable', buildExportPayload);
    });
    $('key-form').addEventListener('submit', function (e) {
      e.preventDefault();
      if (state.busyForm) return;
      var op = state.pendingUnlockOp === 'reveal' ? 'reveal' : 'verify';
      state.pendingUnlockOp = 'verify';
      var payload = buildUnlockPayload(op);
      if (!payload) return;
      if (op === 'reveal') {
        var ok = false;
        try { ok = window.confirm(t('confirm.reveal')); } catch (err) { ok = false; }
        if (!ok) return;
      }
      var btn = $('key-form').querySelector('[data-unlock-op="' + op + '"]');
      submitForm($('key-form'), 'key', 'unlock', payload, btn);
    });
    $('lens-form').addEventListener('submit', function (e) {
      e.preventDefault();
      submitWith($('lens-form'), 'lens', 'lens', buildLensPayload);
    });
    $('lens-mode').addEventListener('change', function () {
      if (state.busyForm) return;
      syncLensModeUI();
    });
    // unlock intent (click happens before the submit event)
    var unlockBtns = document.querySelectorAll('[data-unlock-op]');
    for (i = 0; i < unlockBtns.length; i++) {
      (function (b) {
        b.addEventListener('click', function () {
          if (state.busyForm) return;
          state.pendingUnlockOp = b.getAttribute('data-unlock-op') === 'reveal' ? 'reveal' : 'verify';
        });
      })(unlockBtns[i]);
    }
    // clear buttons
    var clearBtns = document.querySelectorAll('[data-clear-form]');
    for (i = 0; i < clearBtns.length; i++) {
      (function (b) {
        b.addEventListener('click', function () {
          var form = $(b.getAttribute('data-clear-form'));
          if (form) handleClear(form);
        });
      })(clearBtns[i]);
    }
    // browse buttons
    var browseBtns = document.querySelectorAll('[data-browse]');
    for (i = 0; i < browseBtns.length; i++) {
      (function (b) { b.addEventListener('click', function () { openBrowser(b); }); })(browseBtns[i]);
    }
    // bridge input kind
    var kindRadios = document.querySelectorAll('input[name="input_kind"]');
    for (i = 0; i < kindRadios.length; i++) {
      kindRadios[i].addEventListener('change', function () {
        if (state.busyForm) return;
        syncBridgeKindUI(true);
        state.statuses.bridge = null;
        renderStatus('bridge');
      });
    }
    // editing the unlock form drops any revealed key
    $('key-form').addEventListener('input', function (e) {
      if (e.target && e.target.id === 'key-value') return;
      if (state.revealedKey !== null || $('key-value').value !== '') clearKey(true);
    });
    $('key-copy').addEventListener('click', copyKey);
    $('key-hide').addEventListener('click', function () { clearKey(true); });
    // browser modal
    $('browser-go').addEventListener('click', function () {
      if (state.browse) loadBrowse($('browser-path').value, false);
    });
    $('browser-path').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        if (state.browse) loadBrowse($('browser-path').value, false);
      }
    });
    $('browser-up').addEventListener('click', function () {
      if (state.browse && state.browse.parent) loadBrowse(state.browse.parent, false);
    });
    $('browser-select').addEventListener('click', function () {
      if (state.browse && state.browse.current) chooseBrowsePath(state.browse.current);
    });
    $('browser-close').addEventListener('click', closeBrowser);
    $('browser-cancel').addEventListener('click', closeBrowser);
    $('browser-modal').addEventListener('click', function (e) {
      if (e.target === $('browser-modal')) closeBrowser();
    });
    // Escape closes the modal from anywhere while it is open.
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && state.browse) { e.preventDefault(); closeBrowser(); }
    }, true);
    // simple focus trap for Tab inside the modal
    $('browser-modal').addEventListener('keydown', function (e) {
      if (e.key !== 'Tab' || !state.browse) return;
      var modal = $('browser-modal');
      var candidates = modal.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])');
      var vis = [];
      for (var k = 0; k < candidates.length; k++) if (candidates[k].offsetParent !== null) vis.push(candidates[k]);
      if (!vis.length) return;
      var first = vis[0];
      var last = vis[vis.length - 1];
      var active = document.activeElement;
      var inside = modal.contains(active);
      if (e.shiftKey) {
        if (!inside || active === first) { e.preventDefault(); last.focus(); }
      } else if (!inside || active === last) {
        e.preventDefault();
        first.focus();
      }
    });
    // drop key memory when the page goes away
    window.addEventListener('pagehide', function () { clearKey(false); });
    window.addEventListener('beforeunload', function () { clearKey(false); });
  }

  // ------------------------------------------------------------------ start-up

  function readTokenFromLocation() {
    var hash = window.location.hash ? window.location.hash.slice(1) : '';
    if (!hash) return null;
    var token = null;
    try { token = new URLSearchParams(hash).get('token'); } catch (err) { token = null; }
    if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
    // Drop the fragment from the address bar and history entry. The token now
    // lives only in this closure/state. A reload needs the printed URL again.
    try { window.history.replaceState(null, '', window.location.pathname + window.location.search); } catch (err2) { /* ignore */ }
    return token;
  }

  function init() {
    bindEvents();
    var desktopQuery = null;
    try { desktopQuery = new URLSearchParams(window.location.search).get('desktop'); } catch (err3) { desktopQuery = null; }
    state.desktop = desktopQuery === '1';
    if (state.desktop) document.documentElement.setAttribute('data-desktop', '1');
    var stored = null;
    try { stored = window.localStorage.getItem('ctzip.lang'); } catch (err) { stored = null; }
    if (stored === 'zh' || stored === 'en') { state.lang = stored; state.hasStoredLang = true; }
    applyLang();

    var token = readTokenFromLocation();
    if (!token) { showBoot('boot.noToken'); return; }
    state.token = token;
    api('GET', '/api/state').then(function (data) {
      if (!data || !data.ok) { showBoot('boot.unauthorized'); return; }
      state.info = data;
      if (!state.hasStoredLang) state.lang = data.lang === 'en' ? 'en' : 'zh';
      $('version-text').textContent = data.version || '';
      applyDefaults();
      syncBridgeKindUI(false);
      syncLensModeUI();
      state.bootKey = null;
      $('boot-screen').hidden = true;
      $('main').hidden = false;
      applyLang();
    }).catch(function () {
      showBoot('boot.disconnected');
    });
  }

  init();
})();
