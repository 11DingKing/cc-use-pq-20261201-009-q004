# 修复材料保管仓

本地保管仓为文物数字修复工作室保存原始扫描、课堂预览和来源记录。每个封存版本拥有自己独立的材料清单，待收件可在封存前复核。课堂包只能包含经过独立审批的具体预览，档案包由管理员经办。程序用同一内容指纹识别不同路径的复用，原始扫描和来源记录的内容不得通过其他预览路径复制到课堂包。

## 运行

需要 Python 3.11、SQLite 3.37 及以上版本和支持目录文件描述符的 Unix 文件系统。程序使用标准库。在项目根目录运行。

```sh
python3 -m conservault --help
python3 -B -m unittest discover -s tests -v
python3 -m compileall -q conservault
PYTHONPATH=. python3 -B tests/acceptance.py
PYTHONPATH=. python3 -B tests/relay_walkthrough.py
```

端到端示例使用临时目录和合成件，办理实际封存、复核、交付、完整性隔离和恢复。材料本身不会作为程序执行。`tests/relay_walkthrough.py` 另外用两个本地接收馆工作站演练跨馆交接、受理证明、撤回竞态与换人换包，全部身份凭据和文件均为合成材料。

## 开设工作台

应把本地命令视为受操作系统保护的管理接口，在受信任的工作站上运行。操作权限以工作站用户和文件系统保护为边界。命令的人员编号使用工作室岗位登记，在事先受控的操作环境中进行授权判断。不同人员应由值班工作流确认身份。仓库、缓存和临时区只供运行用户使用。向外部保管人员交付时，先准备独立的受限目录。输入和输出路径的父目录应使用真实目录。

```sh
mkdir -p -m 700 local
python3 -m conservault vault --root local/vault init archivist
python3 -m conservault vault --root local/vault staff-set workshop restorer --actor archivist
python3 -m conservault vault --root local/vault staff-set supervisor reviewer --actor archivist
python3 -m conservault vault --root local/vault item-register bronze-handle 合成铜柄 --actor archivist
python3 -m conservault describe --input fixtures/catalog.json --source fixtures/model > local/incoming.json
python3 -m conservault vault --root local/vault stage bronze-intake --input local/incoming.json --source fixtures/model --actor workshop
python3 -m conservault vault --root local/vault stage-seal bronze-intake --actor workshop
```

编目接口接受材料编号、已封存父版本、来件编号、办理原因及文件目录。首版父版本为 0。每份附带内容位于分类同名目录 `scan`、`preview` 或 `provenance`。预览属于同份清单中的某个原始扫描，只支持 UTF-8 说明和简单三列坐标文本。生成的申报清单包含文件长度和 SHA-256。保管操作拒绝未申报项目、链接、路径冲突、执行权限、失配指纹和过量数据。直接入库和先收件再封存使用同一套完整性规则。已封存版本不再修改，更新需引用最新父版本。

## 交付

用 `packet-request` 申请课堂或档案交付，提供 `packet`、`item`、`revision`、`audience`、`paths`、`label` 和 UTC Unix 秒格式的 `until`。选择范围精确到当版文件路径，`classroom` 只包含可用的预览，`archive` 由管理员经办。另一名有复核资格的人员使用 `packet-review` 确认。随后用 `export-queue` 和 `export-prepare` 准备交付包。每份 ZIP 都有可核验清单，课堂 ZIP 不包含原件路径。管理员可用 `custody-proof` 取得历史交付指纹，接收方通过可信途径取得指纹后可独立验证文件。

`handoff` 要求提前登记此次操作的独立编号和目标目录。若复制后程序退出但完成记录尚未写入，可在同一目录用原编号重试。成功移交后的副本如果丢失，应重新登记移交。程序从未覆盖同名的其他内容。权限撤销、超期、材料冻结、对象隔离以及新的受限引用都会影响未来的出库。已交给另一方保存的文件仍需要按实际交付记录追查和处置。

## 跨馆交接与受理核对

复制 ZIP 到发送目录只证明工作室写出了文件。要让接收馆的核验身份、离线核对结果和受理证明可追溯，使用独立的交接协议：发送方保管仓登记**预先核实的接收方凭据**（纯标准库 Ed25519 签名，公钥经受控途径登记），接收馆是另一个独立工作台（独立根目录与处理台账，持有自己的签名私钥并预置发送方公钥）。所有文书都是带固定字段的规范 JSON 并签名；受理证明同时绑定本次文件指纹、指定接收方凭据和发起时填写的**用途**，其他接收方或其他交接编号不能沿用。

一次演练准备三个受限目录：发送/交换目录 `local/exchange`（`mkdir -p -m 700`，与保管仓独立，交接文书和 ZIP 都放在这里）、接收馆甲工作台 `local/recv-a`、接收馆乙工作台 `local/recv-b`（后两者由 `receiver init` 自行创建）。先按上文完成封存、`packet-request`、独立 `packet-review`、`export-queue` 与 `export-prepare`，然后：

```sh
mkdir -p -m 700 local/exchange
# 发送方交换凭据（首次 handover-open 也会自动生成），其公开凭据经可信途径交给接收馆
python3 -m conservault vault --root local/vault studio-identity --actor archivist

# 接收馆开设工作站并预置发送方公钥；cred-museum-a 是该接收方的凭据编号
python3 -m conservault receiver --root local/recv-a init cred-museum-a \
  --name 合成接收馆甲 --studio-credential local/vault/identity/studio-credential.json
# 档案管理员核实凭据后登记指定接收方（接收方不能自行把自己登记进发送方台账）
python3 -m conservault vault --root local/vault receiver-register recv-museum-a \
  --credential local/recv-a/identity/credential.json --name 合成接收馆甲 --actor archivist

# 档案管理员发起交接：复用 handoff 的实际复制与完整性规则，同时写入签名邀约 offer-<编号>.json
python3 -m conservault vault --root local/vault handover-open ho-1 \
  --export classroom-export --receiver recv-museum-a \
  --purpose classroom-offline-accept --directory local/exchange --actor archivist

# 接收馆用预先核实的凭据离线检查交换目录里的真实 ZIP（指纹、清单、每个文件哈希），
# inspect 只看结果；accept 核验通过后出具签名受理证明 receipt-<编号>.json
python3 -m conservault receiver --root local/recv-a inspect --offer local/exchange/offer-ho-1.json
python3 -m conservault receiver --root local/recv-a accept --offer local/exchange/offer-ho-1.json

# 档案管理员收账：验证接收方签名与全部绑定，入账后交接状态为 received
python3 -m conservault vault --root local/vault handover-collect \
  --directory local/exchange --actor archivist
python3 -m conservault vault --root local/vault handover-status ho-1 --actor archivist
python3 -m conservault vault --root local/vault handover-receipt ho-1 --actor archivist
```

`handover-collect` 扫描交换目录中 `receipt-*.json` 与 `ack-*.json` 文书；也可用 `handover-ingest --document 路径` 入账单个证明。同一证明重复交付（包括复制到另一个目录再提交）按证明编号与内容哈希幂等，只恢复进度。`handover-documents ho-1` 可查阅双方交换过的全部文书，包括签名真实但绑定不符或被拒绝的材料。

### 撤回与先后核对

经办人等待收讫时可撤回本次交接（不影响已批准的交付包本身，换人或换包仍可另开交接）：

```sh
python3 -m conservault vault --root local/vault handover-withdraw ho-1 \
  --reason 调整用途 --directory local/exchange --actor archivist
# 撤回通知 withdraw-ho-1-2.json 写入交换目录；接收馆处理后返回签名确认
python3 -m conservault receiver --root local/recv-a withdraw-ack \
  --withdraw local/exchange/withdraw-ho-1-2.json
```

交接状态严格区分三层事实：`local_delivered`（ZIP 已在发送目录完成本地移交）、`received`（有通过绑定核对的受理证明）、`withdrawing`/`withdrawn`（撤回已登记，以及撤回通知是否取得接收馆签名确认）。先后顺序**不比较两台机器的时钟，也不凭晚到的文件名**，只承认文书中的签名处理顺序证据：

- 无撤回时收到有效证明：`received / active`。
- 撤回登记后才收到证明、且尚无撤回确认：保持 `pending_check / awaiting_order_evidence`（待核对）；证明原样保存。
- 接收馆的撤回确认携带其台账中受理事件与撤回事件的单调序号和证明哈希；若签名确认证明受理记录早于撤回处理，且发送方持有对应证明，历史判定为 `received / before_withdrawal_proven`，撤回不能推翻已证实的在先收讫；此后再撤回返回 `already_received`。
- 撤回先被接收馆处理（确认中 `prior` 为空）：交接为 `withdrawn / withdrawal_acknowledged`，接收馆此后不能再出具受理；晚到的旧结果即使签名有效也只作为可核实材料留存（`handover-documents` 可查），不触发有效发放。
- 确认声称存在在先受理但对应证明尚未到达或哈希对不上：继续 `pending_check`；同一证明稍后重新交付即完成核对。

换指定接收方（如乙凭据受理甲的邀约，或乙的签名材料递交甲的交接）会在接收侧报 `receiver_mismatch`、在发送侧以 `binding_rejected`（含 `receiver_mismatch` 等问题）留存，必须为新接收方另行 `receiver-register` 并 `handover-open`；换成内容不同的交付包（指纹或清单不符）同样拒绝绑定，须针对新 `export` 另行受理。`receiver-list`、`receiver-set` 可管理登记凭据，`handover-list` 可按交付包或状态查询交接。

## 复核与恢复

`inspect-version --hold` 和分批 `scrub` 可对照已封存指纹。隔离同一内容会影响所有引用该内容的版本。需要另一名有权限的人员提供一致原件或复核已恢复内容后才可解除。日常值班可先看 `stage-impact`、`packet-diagnose`、`item-summary` 和 `impact`。

`reconcile-list` 区分等待准备、实际已写入但尚未登记、缺少缓存、异常缓存和已撤回缓存。管理员可用 `reconcile-export` 恢复和隔离。索引副本通过 `backup-index` 导出并使用 `verify-index` 核对，可用 `compare-index` 和现有实物比较。索引副本只包含档案和审计数据，原始内容另由保管仓持有。恢复到生产环境前需核对实物、权限和未确认移交记录。
