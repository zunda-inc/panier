# バグ・考慮漏れ調査リスト

アプリケーション全体（`src/`・`tests/`・依存クレートの挙動）を調査し、確認できたバグと考慮漏れを重要度別にまとめた一覧です。

---

## 1. 重大なバグ・セキュリティ上の問題（SSRF / 認可バイパス / 機能不全）

### 1.1 [修正済み] `allow_hosts` にワイルドカードパターン（`*.example.com` 等）を設定すると、対象ドメインへの通信が必ず `403` で失敗する
- **該当箇所**:
  - `src/request_handler.rs` (`on_proxy_request`) → `src/reqwest_dns_resolver.rs` (`PanierReqwestDnsResolver::resolve`) → `src/during_request_inspection.rs` (`check_is_allowed_ip_address_and_host` → `is_hostname_pattern_matched_in_config_hosts` / `is_ip_matched_in_config_hosts`)
  - `src/request_handler.rs` (`on_proxy_request`) → `src/inspection_http_errors.rs` (`map_upstream_reqwest_error`)
- **問題の詳細**:
  - 旧 `check_is_allowed_ip_address` では、`allow_hosts` が `Some` の場合にすべての解決先 IP が `is_ip_matched_in_config_hosts` を満たす必要があったが、`ConfigHost::HostNamePattern(_) => false` となっており、解決対象ホスト名 `name` も検査関数へ渡されていなかった。
  - そのため、`allow_hosts: ["*.trusted.example.org"]`（または `tests/config_file.rs` のテスト例にある `["api.example.com", "*.trusted.example.org"]`）で `sub.trusted.example.org` にアクセスすると、URL 検査（`before_request_inspection`）は通過しても DNS 解決直後に必ず `403 Forbidden (IP address ... is not allowed)` になっていた。
- **修正内容とトレードオフ**:
  - `PanierReqwestDnsResolver::resolve` から解決対象ホスト名 `name` を `check_is_allowed_ip_address_and_host` に渡し、先に `deny_hosts`（ワイルドカードパターンおよび解決後 IP）を検査したうえで、`allow_hosts` のワイルドカードパターンに一致した場合は `allow_hosts` 側の IP 検査を行わずに許可する仕様とした。
  - **運用上のトレードオフ**: ワイルドカードパターンは事前に許可 IP 集合を確定できないため、一致時は `allow_hosts` 側で解決先 IP を検証しない。DNS Rebinding 等による内部ネットワークへの到達を防ぐには、`deny_hosts` でプライベート／ループバック／リンクローカル帯（`10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` 等）を併用して拒否する必要がある（また後述の **1.2** は引き続き別途対処が必要）。

### 1.2 URL（初期リクエスト・リダイレクト先）に IP リテラルを直指定すると DNS 検査がスキップされ、ホスト名指定の `deny_hosts` をバイパスできる
- **該当箇所**:
  - `src/request_handler.rs` (`on_proxy_request`) → `src/before_request_inspection.rs` (`inspect_before_request` → `inspect_url_before_request` → `check_is_allowed_host_pattern`)
  - `src/request_handler.rs` (`on_proxy_request`) → `src/reqwest_redirect_policy.rs` (`build_reqwest_redirect_policy`) → `src/before_request_inspection.rs` (`inspect_url_before_request` → `check_is_allowed_host_pattern`)
  - `src/request_handler.rs` (`on_proxy_request`) → `src/reqwest_dns_resolver.rs` (`PanierReqwestDnsResolver::resolve`) → `src/during_request_inspection.rs` (`check_is_allowed_ip_address_and_host`)
- **問題の詳細**:
  - `reqwest`（内部の `hyper-util`）は URL のホストが IP リテラルの場合、カスタム DNS リゾルバ `Resolve::resolve` を呼び出さない。
  - そのため `deny_hosts: ["internal.example.local"]` のようにホスト名で拒否設定している場合、その実体 IP を `http://192.168.10.20/` のように直接指定（またはリダイレクト）されると、`check_is_allowed_ip_address_and_host` が一度も実行されずに通信が成功する。

### 1.3 URL の userinfo (`http://user:pass@host/`) による `http_request_drop_headers` / `http_request_pass_headers` のバイパス
- **該当箇所**:
  - `src/server.rs` (`build_router`) → `src/request_handler.rs` (`on_proxy_request`)
- **問題の詳細**:
  - `http_request_drop_headers: ["Authorization"]` や `http_request_pass_headers` で `Authorization` を遮断していても、`?req=https://user:secret@api.example.com/` のように URL に認証情報を含めると、ヘッダフィルタ処理後の `client.request(..., query_params.req.as_str())` で `reqwest` が自動的に `Authorization: Basic ...` ヘッダを生成して上流へ送信してしまう。

---

## 2. HTTP プロトコル・コンテンツ検証・DNS のバグ

### 2.1 Hop-by-hop ヘッダが除去されないため、HTTP/2 上流への通信失敗や認証情報漏洩が起きる
- **該当箇所**:
  - `src/request_handler.rs` (`on_proxy_request`) → `src/during_request_filter.rs` (`filter_request_headers` / `filter_response_headers` → `filter_headers`)
- **問題の詳細**（RFC 9110 §7.6.1 / RFC 9113 §8.2.2）:
  - `Connection`, `Keep-Alive`, `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, `Proxy-Authorization`, `Proxy-Authenticate` および `Connection` ヘッダで指名されたヘッダがそのまま転送される。
  - **実害1（HTTP/2 通信エラー）**: 一般的な HTTP/1.1 クライアントが `Connection: keep-alive` や `Transfer-Encoding: chunked` を付与して `panier` にリクエストし、上流の `https://` サーバーと `reqwest` が HTTP/2 (ALPN) で接続すると、`h2` クライアントが connection-specific header 違反としてエラーにし `502 Bad Gateway` になる。
  - **実害2（情報漏洩・誤動作）**: プロキシ宛ての `Proxy-Authorization` が上流オリジンへ漏洩するほか、`Connection: close` 等も上流／下流へそのまま透過する。

### 2.2 `http_response_validate_content` 有効かつ `http_response_size_limit` 未設定時のメモリ枯渇（Decompression Bomb / OOM）
- **該当箇所**:
  - `src/server.rs` (`build_router`) → `src/request_handler.rs` (`on_proxy_request`)
- **問題の詳細**:
  - コンテンツ検証が有効な場合は `gzip` / `brotli` / `zstd` / `deflate` 自動展開を有効化したうえで、`http_response_size_limit: None` だと `upstream_body.collect().await` で**サイズ上限なしに展開後ボディ全体をメモリ上にバッファリング**する。数 KB の圧縮爆弾（gzip bomb 等）で容易に OOM クラッシュする。

### 2.3 コンテンツ検証（JSON / XML）の複数の判定バグ・考慮漏れ
- **該当箇所**:
  - `src/request_handler.rs` (`on_proxy_request`) → `src/after_request_inspection.rs` (`validate_response_content` → `validate_json`) → `src/json_depth_visitor.rs` (`JsonDepthVisitor`)
  - `src/request_handler.rs` (`on_proxy_request`) → `src/after_request_inspection.rs` (`validate_response_content` → `validate_xml`)
- **問題の詳細**:
  1. **128bit を超える整数を含む正当な JSON が不正扱いになる**: `u128` / `i128` を超える桁数の整数（RFC 8259 で有効）を含む JSON を検証すると、`JiterDeserializer` + `JsonDepthVisitor` が対応しておらず `502 InvalidResponseContent` になる。
  2. **`<!DOCTYPE ...>` や UTF-16 を含む正当な XML がすべて拒否される**: `roxmltree::ParsingOptions::default()` は `allow_dtd: false` のため DTD 宣言を持つ標準的な XML（RSS / SVG / XHTML / plist 等）がすべてエラーになる（XXE / Billion Laughs 対策として意図的なら仕様明記が必要）。また `std::str::from_utf8` 前提のため XML 1.0 必須の UTF-16 等も拒否される。
  3. **XML の `max_nodes` が暗黙の `Document` ルートノードを 1 個として数える**: `<a/>` のような単一要素でもノード数 `2` と判定され、`max_nodes: 1` ではあらゆる XML が `MaxNodesExceeded` になる。
  4. **`Content-Type` ヘッダを一切検証していない**: 上流が `Content-Type: text/html` で `"<script>alert(1)</script>"`（JSON 文字列として妥当）や `<html...><script>...</script></html>`（XML として妥当）を返しても検証を通過し、`Content-Type: text/html` のままクライアントへ返却される。
  5. **上流のエラー応答（`401`/`404`/`500` 等のプレーンテキストや空ボディ）や `205 Reset Content` も一律 `502` に潰れる**: `has_no_message_body`（`HEAD`, `1xx`, `204`, `304`）以外のステータスでは空ボディやテキストエラー応答も JSON/XML パースにかけられ、上流のステータスコードが失われて `502 Bad Gateway` になる。

### 2.4 設定内のホスト名が 1 つでも名前解決失敗（`NXDomain` 等）すると全通信が `502` になり、CDN 環境でも誤拒否が起きる
- **該当箇所**:
  - `src/request_handler.rs` (`on_proxy_request`) → `src/reqwest_dns_resolver.rs` (`PanierReqwestDnsResolver::resolve`) → `src/during_request_inspection.rs` (`check_is_allowed_ip_address_and_host` → `ConfigHostName::lookup_ip` / `is_ip_matched_in_config_hosts`)
- **問題の詳細**:
  1. **単一障害点**: リクエストのたびに `allow_hosts` と `deny_hosts` 内の全 `HostName` を直列に DNS 解決し、`?` で即エラー返却している。たとえば `deny_hosts` に入れた古いドメインが 1 つ失効して `NXDomain` になっただけで、無関係な許可ホストへの全リクエストが `502 Bad Gateway` で停止する。
  2. **CDN / ラウンドロビン DNS での自己不一致**: `PanierReqwestDnsResolver::resolve` で対象ホストを解決した直後に、`check_is_allowed_ip_address_and_host` 内で同じ設定ホストを**もう一度** `lookup_ip` している。TTL が短い CDN / ALB 等で 1 回目と 2 回目で異なる IP サブセットが返ると、`allow_hosts: ["api.example.com"]` で `api.example.com` 自身にアクセスしているにもかかわらず `403 IPAddressNotAllowed` になる。また IPv4 CIDR のみを `allow_hosts` に書いた場合、デュアルスタックドメインが `AAAA` レコードも返すと全 IP 一致条件により `403` になる。

---

## 3. パフォーマンス・運用・インターフェース上の考慮漏れ

### 3.1 リクエストごとの `reqwest::Client` 生成とタイムアウト未設定（DoS / リソース枯渇リスク）
- **該当箇所**:
  - `src/server.rs` (`start_server` → `build_router`) → `src/request_handler.rs` (`on_proxy_request`)
  - `src/request_handler.rs` (`on_proxy_request`) → `src/inspection_http_errors.rs` (`map_upstream_reqwest_error`)
- **問題の詳細**:
  - 毎リクエスト `reqwest::Client::builder()...build()` を呼んでいるため、リクエストごとに OS/TLS 証明書ベリファイアの初期化と新規コネクションプール作成が走り、上流への Keep-Alive 再利用が一切効かず高負荷時にソケット／エフェメラルポート枯渇を招く。
  - また `connect_timeout` / `timeout` / `read_timeout` が一切設定されていないため、上流が応答を返さないまま接続を維持すると永久に待機し続ける（`map_upstream_reqwest_error` の `GATEWAY_TIMEOUT` 分岐も実質機能しない）。

### 3.2 `http_request_pass_headers` 設定時に固定長リクエストが強制的に `Transfer-Encoding: chunked` 化される
- **該当箇所**:
  - `src/request_handler.rs` (`on_proxy_request`) → `src/during_request_filter.rs` (`filter_request_headers` → `filter_headers`)
- **問題の詳細**:
  - `tests/config_file.rs` の設定例のように `http_request_pass_headers: ["Accept", "Content-Type"]` を設定すると `Content-Length` が落とされ、ボディも常に `Body::wrap_stream` でストリーム化されるため、固定長 `POST` / `PUT` がすべて `Transfer-Encoding: chunked` に変換される。`Content-Length` 必須の上流 API（S3 等）が `411 Length Required` で失敗する。

### 3.3 クライアントへのエラーレスポンスによる内部情報漏洩（内部 DNS オラクル）
- **該当箇所**:
  - `src/request_handler.rs` (`on_proxy_request`) → `src/reqwest_dns_resolver.rs` (`PanierReqwestDnsResolver::resolve`) → `src/during_request_inspection.rs` (`check_is_allowed_ip_address_and_host` → `ConfigHostName::lookup_ip`)
  - `src/request_handler.rs` (`on_proxy_request`) → `src/inspection_http_errors.rs` (`map_upstream_reqwest_error`)
- **問題の詳細**:
  - `IPAddressNotAllowed` が解決後の内部 IP アドレス（`"IP address 10.0.0.5 is not allowed"`）をそのままレスポンス JSON に含めるため、内部ホスト名の IP を特定するオラクルとして悪用できる。
  - `FailedToLookupHost` も設定ファイル内の非公開ホスト名や内部リゾルバエラー詳細を外部クライアントへ露出する。

### 3.4 その他の細かな考慮漏れ
- **アクセスログ／エラーログ未出力 & `--check-config` の出力抑制**:
  - 該当箇所: `src/main.rs` (`main`) → `src/logger.rs` (`set_loglevel_by_config`)、`src/server.rs` (`start_server` → `build_router`) → `src/request_handler.rs` (`on_proxy_request`)
  - `src/config_file.rs` に `log_level` 設定があるにもかかわらず、`src/main.rs` 以外のサーバー・ハンドラ・検査処理にログ出力が 1 箇所もない。
  - また `log_level: warn` 以上に設定すると、`src/main.rs` の `--check-config` 実行時の `info!("Your configuration is valid.")` も表示されなくなる。
- **`--check-config` で検出できない無効設定**:
  - 該当箇所: `src/main.rs` (`main`) → `src/config_file_tools.rs` (`parse_config_file`) → `src/config_file.rs` (`PanierConfig`, `Proxy`)、`src/server.rs` (`build_router`)
  - プロキシ名に `/` を含む名前や空文字 `""` を定義しても `/proxy/{proxy_name}` ルートでは永久に `404` になる。
  - ステータスコードに `999` 等の不正値、ヘッダ名に不正文字を設定しても `--check-config` を通過する。
- **リダイレクト非追従（`3xx` をそのままクライアントへ返す）設定の不在**:
  - 該当箇所: `src/request_handler.rs` (`on_proxy_request`) → `src/reqwest_redirect_policy.rs` (`build_reqwest_redirect_policy`)
  - `src/reqwest_redirect_policy.rs` において `http_max_redirects: 0` は `3xx` 受信時に `502 Bad Gateway` を返す仕様になっており、リダイレクトを追従せず `3xx` レスポンス自体をクライアントに透過させるモードがない。
- **ホスト名正規表現の先頭アンダースコア制限・文字数上限**:
  - 該当箇所: `src/config_file_tools.rs` (`parse_config_file`) → `src/config_file.rs` (`Proxy`) → `src/config_host.rs` (`ConfigHost::try_from` → `ConfigHost::new` → `ConfigHostName::new` / `ConfigHostNamePattern::new`)
  - `src/config_host.rs` の `HOST_NAME_PATTERN` はラベル先頭の `_`（`_mta-sts.example.com` や内部サービス名）を拒否する一方、DNS 長さ制限（ラベル 63 文字・全体 253 文字）をチェックしていない。
- **Graceful Shutdown 未実装**:
  - 該当箇所: `src/main.rs` (`main`) → `src/server.rs` (`start_server`)
  - `src/server.rs` の `start_server` で `SIGTERM` / `SIGINT` シグナルハンドリング（`with_graceful_shutdown`）がなく、停止時に処理中のストリームが即切断される。
