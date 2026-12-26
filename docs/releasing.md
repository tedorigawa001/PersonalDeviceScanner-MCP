# リリース手順（npm）

## npmでの公開

npm パッケージ `personal-device-scanner-mcp`（0.1.2 までの旧名は `personal-pc-scanner-mcp`）は、GitHub のリリースを公開すると
ワークフロー「Publish to npm」（`.github/workflows/publish-npm.yml`）がステージド公開として提出します。
npmjs.com で所有者が 2FA で承認するまで、利用者には届きません。

- **認証**：信頼された公開元（trusted publishing、OIDC）。npm のトークンを GitHub に保存しません。
- **出自の証明**：公開リポジトリからの公開なので、npm がどのコミットとワークフローから作ったか（provenance）を記録します。
  ステージド公開でも付くことを 0.1.1 で確認しました（SLSA provenance v1、Sigstore の透明性ログに記録）。
- **ジョブの分離**：テストのジョブは PyPI からパッケージを導入するため、公開用のトークンを要求する権限（`id-token`）を与えていません。
  公開のジョブは何も導入せず、`npm stage publish` だけを実行します。

## 最初に一度だけ行う設定（所有者）

npmjs.com でパッケージの設定を開き、次を行います。

1. **Trusted publishing** に GitHub Actions を追加する
   - Organization or user：`tedorigawa001`
   - Repository：`PersonalDeviceScanner-MCP`
   - Workflow filename：`publish-npm.yml`
   - Environment name：空欄
   - 許可する操作：`npm stage publish` のみ（`npm publish` は許可しない）
2. **Publishing access** で「Require two-factor authentication and disallow bypass 2fa tokens (recommended)」を選ぶ
   （2FA を迂回するトークンによる公開を禁止します。信頼された公開元からのステージド公開は影響を受けません。
   以前の表示は「Require two-factor authentication and disallow tokens」）

npm は保存時に設定を検証しないため、誤りは最初の公開のときに分かります。
`package.json` の `repository.url` は、このリポジトリの URL と完全に一致している必要があります。

## 脆弱性チェックとリリースの前に確かめる新しい版

OSV の照合はロックした Python パッケージだけを対象にします。次の新しい版とそのセキュリティ修正は、公式のリリース一覧で別に確かめ、
前回の確認から今回までに出たものを脆弱性チェックの記録に書きます
（2026-11-18 の ClamAV 1.5.5／1.4.7 を、2026-12-22 まで見落としていました）。

- **エンジン**：[ClamAV](https://github.com/Cisco-Talos/clamav/releases)、[osquery](https://github.com/osquery/osquery/releases)、
  [Platform-Tools（adb）](https://developer.android.com/tools/releases/platform-tools)。README と SECURITY の版の案内、まとめ検査の対応版も見直します
- **MCP Python SDK**：[リリース一覧](https://github.com/modelcontextprotocol/python-sdk/releases)。脆弱性として登録されない、
  サーバーが止まるなどの不具合の修正も見ます
- **Python と Node.js**：CI・SBOM の基準にしている系列のセキュリティ修正
- **GitHub Actions**：ワークフローでコミットに固定しているアクション

## リリースのたびに行うこと

1. バージョンを3か所で同じ値に上げる：`package.json`、`pyproject.toml`、`pc_scanner/__init__.py`
   （一致しないと npm のテストが失敗します）
2. コミットして push し、CI の23ジョブがすべて成功することを確認する。macOS の7ジョブ（Python 3件、npm 4件）が含まれていることも見る
   （`docs/` だけの push では macOS を省いて16ジョブになる。版を上げるコミットは `docs/` 以外も変えるので省かれない）。
   macOS のジョブが「not acquired by Runner」で打ち切られたら、時間を置いて `gh run rerun <run-id> --failed` で再実行する。
   macOS も含めて試し直したいときは `gh workflow run ci.yml` で全ジョブを動かせる
3. タグ `v<バージョン>` で GitHub のリリースを公開する。例：

   ```sh
   gh release create v0.1.1 --title "v0.1.1" --notes "変更点"
   ```

4. ワークフロー「Publish to npm」が、タグとバージョンの一致を確かめ、テストしてからステージド公開を提出する
5. npmjs.com の「Staged Packages」タブで内容を確認し、2FA で承認する（CLI なら `npm stage approve <stage-id>`）

## うまくいかないとき

- **`npm error code E401` / `Unable to authenticate, your authentication token seems to be invalid.`**：
  信頼された公開元（OIDC）での認証が npm に拒否され、トークンでの認証に切り替わって失敗しています。
  npmjs.com の Trusted publishing の設定（上の「最初に一度だけ行う設定」の値、とくに Environment name が空欄か）を確認してください。
  直したら、新しいリリースは作らずに、失敗したジョブだけを再実行します：`gh run rerun <run-id> --failed`

## 公開後の確認

```sh
npm view personal-device-scanner-mcp@<バージョン> dist.integrity dist.attestations
```

- `dist.attestations` があれば provenance が付いています。npmjs.com のパッケージのページにも表示されます。
- 空のフォルダーで `npm install personal-device-scanner-mcp@<バージョン>` してから `npm audit signatures` を実行し、
  「verified attestation」と表示されることを確かめます。
- 公開物の `dist.integrity` が、リリースしたコミットで `npm pack --json` して得た `integrity` と一致することを確かめます。
- リポジトリの外で `npx -y personal-device-scanner-mcp@<バージョン> setup` を実行し、導入できることを確かめます。
