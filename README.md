# Aris Source

用于 AltStore Classic 的第三方应用源。

常规源收录：

- [Mikan / 蜜柑计划](https://github.com/iota9star/mikan_flutter)
- [MeloX](https://github.com/youshen2/MeloX)
- [Venera Prime](https://github.com/venera-app/venera-prime)

NSFW 源收录：

- [IwrQk](https://github.com/h-sumiya/iwrqk)
- [Love Iwara](https://github.com/FoxSensei001/LoveIwara)

## 添加源

常规源：

```text
https://raw.githubusercontent.com/Lyaiya/altstore-aris/main/dist/source.json
```

NSFW 源：

```text
https://raw.githubusercontent.com/Lyaiya/altstore-aris/main/dist/source-nsfw.json
```

## 更新

GitHub Actions 会每天检查上游 Release，并在有新版本时更新 `data/apps/` 中的数据，重新生成 `dist/` 中的源文件并提交到仓库。

某个上游更新失败时，工作流会继续检查其他应用，推送成功项，并在日志中列出失败原因。首次同步会下载 IPA 并核对大小。上游提供 SHA-256 时，脚本还会校验摘要，并在应用目录生成 `asset-cache.json`。后续同步会根据资产 ID、摘要和本地元数据判断能否跳过下载。删除该文件可强制重新解析。

每个应用保存在 `data/apps/<slug>/` 目录中：`app.json` 存放 AltStore 元数据，`versions.json` 只保留最近 5 个版本，`upstream.toml` 存放上游 Release 的更新规则。源级元数据保存在 `data/sources/` 中。

修改 `data/sources/` 或 `data/apps/` 中的文件后，可使用 Python 3.15 或更高版本在本地生成两个源文件：

```bash
python scripts/update_source.py --build-only
```
