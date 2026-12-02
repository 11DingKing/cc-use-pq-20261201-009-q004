from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from . import codec as c
from . import receiver as receiver_station
from .collections import accessions, chronicle, condition, diagnosis, exposure, handoff, permissions, reclaim
from .collections import reconcile, relay as relay_collection, scrub, staff, transfers, tray
from .files import checkpoint, compare_index, custody, describe, safeio
from .files.vault import PACKET_LIMIT, Vault
from .registry import Registry

LIMIT = c.integer(1, 100)


def arg_type(check):
    def convert(value):
        try:
            return check(value)
        except (c.Error, ValueError) as exc:
            raise argparse.ArgumentTypeError(str(exc)) from None
    return convert


def numeric(test):
    return arg_type(lambda n: test(int(n)))


class Flag:
    def __init__(self, name, **attrs):
        self.name = name
        self.attrs = attrs

    def add(self, parser):
        parser.add_argument(self.name, **self.attrs)


IDENTIFIER = arg_type(c.identifier)
DIGEST = arg_type(c.sha)
RELATIVE = arg_type(safeio.relative)
NOTE = arg_type(c.text(240))
NUMBER = numeric(c.sequence)
OFFSET = numeric(c.cursor)
WHO = Flag("--actor", required=True, type=IDENTIFIER)
ITEM = Flag("item", type=IDENTIFIER)
AT = Flag("--item", type=IDENTIFIER)
REV = Flag("revision", type=NUMBER)
CODE = Flag("code", type=IDENTIFIER)
HASH = Flag("digest", type=DIGEST)
REASON = Flag("reason", type=NOTE)
FORM = Flag("--input", required=True, help="UTF-8 JSON 文件，- 读取标准输入")
SOURCE = Flag("--source", required=True, type=Path)
FOLDER = Flag("--directory", required=True, type=Path)
LIM = Flag("--limit", type=numeric(LIMIT), default=25)
AFTER = Flag("--after", type=OFFSET, default=0)
NEXT_CODE = Flag("--after", type=IDENTIFIER)
NEXT_DIGEST = Flag("--after", type=DIGEST)
THROUGH = Flag("--through", type=OFFSET)


def payload(path):
    if path == "-":
        return c.read_json(sys.stdin.buffer.read(c.MAX_BYTES + 1))
    with Path(path).open("rb") as source:
        return c.read_json(source.read(c.MAX_BYTES + 1))


def verify_copy(desk, _vault, args):
    with safeio.open_root(args.source.parent) as parent:
        data = safeio.read_at(parent, args.source.name, max_size=PACKET_LIMIT)
    return chronicle.verify_copy(desk, args.actor, args.code, data)


@dataclass(frozen=True)
class Action:
    run: object
    args: tuple[Flag, ...]
    title: str
    mode: str = "read"


ACTIONS = {
    "staff-set": Action(
        lambda t, v, a: staff.change(t, a.actor, a.code, a.role, not a.disable),
        (CODE, Flag("role", choices=("restorer", "reviewer")), Flag("--disable", action="store_true")),
        "登记或停用工作岗位", "write"),
    "staff-list": Action(lambda t, v, a: staff.roster(t, a.actor, a.after or "", a.limit),
                         (NEXT_CODE, LIM), "列出已登记人员"),
    "item-register": Action(lambda t, v, a: accessions.register(t, a.actor, a.item, a.title),
                            (ITEM, Flag("title", type=arg_type(c.text(160)))), "登记修复材料", "write"),
    "item-list": Action(lambda t, v, a: accessions.list_items(t, a.actor, a.after or "", a.limit, a.include_frozen),
                        (NEXT_CODE, LIM, Flag("--include-frozen", action="store_true")), "列出材料"),
    "item-freeze": Action(lambda t, v, a: accessions.freeze(t, a.actor, a.item, not a.reopen, a.reason),
                          (ITEM, REASON, Flag("--reopen", action="store_true")), "冻结或恢复材料办理", "write"),
    "intake": Action(lambda r, v, a, n: accessions.intake(r, v, a.actor, payload(a.input), a.source, n),
                     (FORM, SOURCE), "检查真实文件并封存修复版本", "external"),
    "stage": Action(lambda r, v, a, n: tray.put(r, v, a.actor, a.code, payload(a.input), a.source, n),
                    (CODE, FORM, SOURCE), "核对实物并保存待入库批次", "external"),
    "stage-preview": Action(lambda t, v, a: tray.preview(t, v, a.actor, a.code),
                            (CODE,), "核查待入库父版本与现有材料"),
    "stage-impact": Action(lambda t, v, a: exposure.planned(t, a.actor, a.code, a.limit),
                           (CODE, LIM), "预查来件会收紧的现有课堂交付"),
    "classroom-aliases": Action(lambda t, v, a: exposure.active_aliases(t, a.actor, a.digest, a.after or "", a.limit),
                                (HASH, NEXT_CODE, LIM), "查看同一内容在课堂申请的引用"),
    "stage-seal": Action(lambda t, v, a: tray.finish(t, v, a.actor, a.code),
                         (CODE,), "将收件批次封存入库", "write"),
    "stage-cancel": Action(lambda t, v, a: tray.abandon(t, a.actor, a.code, a.reason),
                           (CODE, REASON), "取消尚未封存的来件", "write"),
    "stage-list": Action(lambda t, v, a: tray.menu(t, a.actor, item=a.item, after=a.after or "", state=a.state, limit=a.limit),
                         (AT, NEXT_CODE, LIM, Flag("--state", choices=("queued", "admitted", "cancelled"))), "查询待件状态"),
    "revisions": Action(lambda t, v, a: accessions.list_revisions(t, a.actor, a.item, a.after, a.limit),
                        (ITEM, AFTER, LIM), "按编号查询封存历史"),
    "version": Action(lambda t, v, a: accessions.snapshot(t, a.actor, a.item, a.revision),
                      (ITEM, REV), "核对一份保护档案的材料"),
    "manifest": Action(lambda t, v, a: chronicle.sealed_manifest(t, a.actor, a.item, a.revision),
                       (ITEM, REV), "核对历史清单指纹"),
    "compare": Action(lambda t, v, a: chronicle.compare(t, a.actor, a.item, a.older, a.newer),
                      (ITEM, Flag("older", type=NUMBER), Flag("newer", type=NUMBER)), "解释两个封存版本的材料差异"),
    "preview-source": Action(lambda t, v, a: chronicle.trace_preview(t, a.actor, a.item, a.revision, a.path),
                             (ITEM, REV, Flag("path", type=RELATIVE)), "追查课堂预览的来源及受限重用"),
    "packet-request": Action(lambda t, v, a: permissions.initiate(t, a.actor, payload(a.input)),
                             (FORM,), "申请范围明确的课堂或档案交付", "write"),
    "packet-review": Action(lambda t, v, a: permissions.approve(t, a.actor, a.code) if a.reject is None
                            else permissions.deny(t, a.actor, a.code, a.reject),
                            (CODE, Flag("--reject", type=NOTE)), "独立复核交付", "write"),
    "packet-revoke": Action(lambda t, v, a: permissions.withdraw(t, a.actor, a.code, a.reason),
                            (CODE, REASON), "停止未来交付并保存审计", "write"),
    "packet-list": Action(lambda t, v, a: permissions.listing(t, a.actor, after=a.after or "", limit=a.limit,
                                                            item=a.item, state=a.state),
                          (AT, NEXT_CODE, LIM, Flag("--state", choices=("pending", "approved", "revoked", "rejected"))),
                          "查看交付申请"),
    "packet-diagnose": Action(lambda t, v, a: diagnosis.packet_state(t, a.actor, a.code),
                             (CODE,), "查明当前可交付范围和阻塞原因"),
    "export-queue": Action(lambda t, v, a: transfers.enqueue(t, a.actor, a.packet, a.code),
                           (Flag("packet", type=IDENTIFIER), CODE), "登记交付准备操作", "write"),
    "export-prepare": Action(lambda t, v, a: transfers.prepare(t, v, a.actor, a.code),
                             (CODE,), "在受控保管区准备交付包", "write"),
    "export-status": Action(lambda t, v, a: diagnosis.export_state(t, v, a.actor, a.code),
                            (CODE,), "核对实际就绪和交付历史"),
    "handoff": Action(lambda r, v, a, n: handoff.deliver(r, v, a.actor, a.code, a.export, a.directory, n),
                      (CODE, Flag("export", type=IDENTIFIER), FOLDER), "送交已审核档案到独立受控目录", "external"),
    "handoff-list": Action(lambda t, v, a: handoff.listing(t, a.actor, export_id=a.code, after=a.after or "",
                                                        limit=a.limit, unfinished=a.unfinished),
                           (CODE, NEXT_CODE, LIM, Flag("--unfinished", action="store_true")),
                           "按交付包查看待确认的外部移交"),
    "handoff-status": Action(lambda t, v, a: handoff.status(t, a.actor, a.code),
                             (CODE,), "查看交付尝试是否已经确认"),
    "custody-proof": Action(lambda t, v, a: custody.describe_record(t, a.actor, a.code),
                            (CODE,), "提取交付指纹和必要的监管历史"),
    "studio-identity": Action(lambda t, v, a: relay_collection.studio_identity(t, v, a.actor),
                              (), "生成或核对发送方交换凭据", "write"),
    "receiver-register": Action(lambda t, v, a: relay_collection.register_receiver(
                                    t, a.actor, a.code, a.credential, a.name),
                                (CODE, Flag("--credential", required=True, type=Path),
                                 Flag("--name", type=arg_type(c.text(160)))),
                                "预先核实并登记指定接收方凭据", "write"),
    "receiver-list": Action(lambda t, v, a: relay_collection.list_receivers(t, a.actor, a.after or "", a.limit),
                           (NEXT_CODE, LIM), "列出已登记接收方"),
    "receiver-set": Action(lambda t, v, a: relay_collection.set_receiver_enabled(
                               t, a.actor, a.code, not a.disable),
                           (CODE, Flag("--disable", action="store_true")),
                           "启用或停用接收方凭据", "write"),
    "handover-open": Action(lambda r, v, a, n: relay_collection.open_handover(
                               r, v, a.actor, a.code, a.export, a.receiver, a.purpose,
                               a.directory, n),
                           (CODE, Flag("--export", required=True, type=IDENTIFIER),
                            Flag("--receiver", required=True, type=IDENTIFIER),
                            Flag("--purpose", required=True, type=NOTE), FOLDER),
                           "向指定接收方发起交接并送出交付包", "external"),
    "handover-withdraw": Action(lambda r, v, a, n: relay_collection.withdraw(
                                r, v, a.actor, a.code, a.reason, a.directory, n),
                            (CODE, Flag("--reason", required=True, type=NOTE), FOLDER),
                            "等待收讫时撤回本次交接并送达撤回通知", "external"),
    "handover-collect": Action(lambda t, v, a: relay_collection.collect(
                                   t, v, a.actor, a.directory),
                               (FOLDER,), "核验收回目录中的受理证明与撤回确认", "write"),
    "handover-ingest": Action(lambda t, v, a: relay_collection.ingest_path(
                                  t, a.actor, a.document),
                              (Flag("--document", required=True, type=Path),),
                              "核对并入账单个对方文书", "write"),
    "handover-status": Action(lambda t, v, a: relay_collection.status(t, a.actor, a.code),
                              (CODE,), "核对交接、本地移交、收讫与撤回状态"),
    "handover-documents": Action(lambda t, v, a: relay_collection.documents(t, a.actor, a.code),
                                 (CODE,), "查阅双方交换过的全部可核实文书"),
    "handover-receipt": Action(lambda t, v, a: relay_collection.receipt_view(t, a.actor, a.code),
                               (CODE,), "出示绑定本次文件、接收方与用途的受理证明"),
    "handover-list": Action(lambda t, v, a: relay_collection.listing(
                                t, a.actor, export_id=a.export, state=a.state,
                                after=a.after or "", limit=a.limit),
                            (NEXT_CODE, LIM, Flag("--export", type=IDENTIFIER),
                             Flag("--state", choices=("offered", "local_delivered", "received",
                                                       "withdrawing", "pending_check", "withdrawn"))),
                            "按交付包或状态查询跨馆交接"),
    "verify-copy": Action(verify_copy, (CODE, SOURCE), "核对外部副本与原交付"),
    "worklist": Action(lambda t, v, a: chronicle.worklist(t, a.actor, a.item, a.after or "", a.limit),
                       (ITEM, NEXT_CODE, LIM), "查询指定材料的交付准备与移交记录"),
    "inspect-version": Action(lambda t, v, a: condition.check_revision(t, v, a.actor, a.item, a.revision, a.hold),
                              (ITEM, REV, Flag("--hold", action="store_true")), "检查实物内容与封存指纹", "write"),
    "hold-object": Action(lambda t, v, a: condition.hold(t, a.actor, a.digest, a.reason),
                          (HASH, REASON), "隔离该指纹所涉及的全部副本", "write"),
    "restore-object": Action(lambda t, v, a: condition.restore(t, v, a.actor, a.digest, a.evidence, a.source),
                             (HASH, Flag("evidence", type=NOTE), Flag("--source", type=Path)),
                             "独立复核和还原已隔离的内容", "write"),
    "impact": Action(lambda t, v, a: condition.impact(t, a.actor, a.digest, after=a.after, limit=a.limit),
                     (HASH, AFTER, LIM), "核对对象影响的材料范围"),
    "cases": Action(lambda t, v, a: condition.cases(t, a.actor, after=a.after, limit=a.limit, state=a.state),
                    (AFTER, LIM, Flag("--state", choices=("open", "closed"))), "查看隔离及恢复记录"),
    "item-summary": Action(lambda t, v, a: diagnosis.summary(t, a.actor, a.item),
                           (ITEM,), "汇总最新封存对象和待确认交付"),
    "findings": Action(lambda t, v, a: diagnosis.findings(t, a.actor, a.item, a.limit),
                       (ITEM, LIM), "查看材料所受隔离影响"),
    "scrub-begin": Action(lambda t, v, a: scrub.begin(t, a.actor, a.code, a.item),
                          (CODE, AT), "建立可分批复核的完整性范围", "write"),
    "scrub-step": Action(lambda t, v, a: scrub.advance(t, v, a.actor, a.code, a.limit),
                         (CODE, LIM), "核验一批对象和隔离异常", "write"),
    "scrub-status": Action(lambda t, v, a: scrub.results(t, a.actor, a.code, a.after or "", a.limit, a.verdict),
                           (CODE, NEXT_DIGEST, LIM, Flag("--verdict", choices=("verified", "held", "unhealthy"))),
                           "查看检查覆盖及历史判定"),
    "reconcile-list": Action(lambda t, v, a: reconcile.inspect(t, v, a.actor, after=a.after or "", limit=a.limit),
                             (NEXT_CODE, LIM), "比较索引和实际保管区"),
    "reconcile-export": Action(lambda t, v, a: reconcile.settle(t, v, a.actor, a.code),
                               (CODE,), "恢复待登记的缓存、隔离或清理旧交付", "write"),
    "unattached": Action(lambda t, v, a: reclaim.inspect(t, v, a.actor, a.after or "", a.limit),
                         (NEXT_DIGEST, Flag("--limit", type=numeric(c.integer(1,reclaim.MAX_SAMPLE)), default=20)),
                         "列出无档案和待件引用的可清理仓库对象"),
    "discard-confirmed": Action(lambda t, v, a: reclaim.discard(t, v, a.actor, payload(a.input)),
                                (FORM,), "核对确认后清理未引用的对象", "write"),
    "clean-temporary": Action(lambda t, v, a: reclaim.clean(t, v, a.actor, a.limit),
                              (LIM,), "清理由中断遗留的原子写入文件", "write"),
    "backup-index": Action(lambda r, v, a, n: checkpoint.backup(r, a.output, a.actor, n),
                           (Flag("--output", type=Path, required=True),), "生成一致的索引副本", "external"),
    "compare-index": Action(lambda t, v, a: compare_index.verify_objects(t, v, a.actor, a.source, a.digest,
                                                                        after=a.after or "", limit=a.limit),
                            (SOURCE, HASH, NEXT_DIGEST, LIM), "将离线索引与当前对象保管情况比对"),
    "vault-inventory": Action(lambda t, v, a: checkpoint.workload(t, v, a.actor, after=a.after or "", limit=a.limit),
                              (NEXT_DIGEST, LIM), "核对内容仓覆盖情况"),
    "audit": Action(lambda t, v, a: chronicle.audit_feed(t, a.actor, after=a.after, through=a.through,
                                                        limit=a.limit, action=a.action_name, subject=a.subject),
                    (AFTER, THROUGH, LIM, Flag("--subject", type=arg_type(c.text(100))), Flag("--action-name", type=NOTE)),
                    "按可固定上限的序号读取操作审计"),
}


def parser():
    root = argparse.ArgumentParser(description="文物数字修复材料保管与交付")
    modes = root.add_subparsers(dest="mode", required=True)
    make = modes.add_parser("describe", help="根据目录内容和已有编目信息生成清单")
    FORM.add(make)
    SOURCE.add(make)
    verify = modes.add_parser("verify-index", help="核对非活动索引副本")
    SOURCE.add(verify)
    verify.add_argument("--sha256", type=DIGEST)
    verify_file = modes.add_parser("verify-packet", help="凭已核实的交付指纹检查离线文件")
    SOURCE.add(verify_file)
    verify_file.add_argument("digest", type=DIGEST)
    receiver = modes.add_parser("receiver", help="接收馆工作站：凭据、离线核验与受理证明")
    receiver.add_argument("--root", required=True, type=Path, help="接收馆独立工作台目录")
    r_actions = receiver.add_subparsers(dest="r_action", required=True)
    r_init = r_actions.add_parser("init", help="开设接收馆并生成预先核实的身份凭据")
    r_init.add_argument("credential", type=IDENTIFIER)
    r_init.add_argument("--name", required=True, type=arg_type(c.text(160)))
    r_init.add_argument("--studio-credential", type=Path,
                        help="通过可信途径取得的发送方公开凭据文件")
    r_actions.add_parser("credential", help="输出本工作站的公开身份凭据")
    r_pin = r_actions.add_parser("pin-studio", help="预置或更新发送方公开凭据")
    r_pin.add_argument("--credential", required=True, type=Path)
    r_inspect = r_actions.add_parser("inspect", help="离线检查邀约文件但不出具证明")
    r_inspect.add_argument("--offer", required=True, type=Path)
    r_inspect.add_argument("--credential", type=IDENTIFIER)
    r_accept = r_actions.add_parser("accept", help="离线核验实际文件并出具签名受理证明")
    r_accept.add_argument("--offer", required=True, type=Path)
    r_accept.add_argument("--credential", type=IDENTIFIER)
    r_ack = r_actions.add_parser("withdraw-ack", help="处理撤回通知并返回到达确认与顺序证据")
    r_ack.add_argument("--withdraw", required=True, type=Path)
    r_actions.add_parser("ledger", help="查看接收馆处理台账")
    vault = modes.add_parser("vault", help="操作本地保管仓")
    vault.add_argument("--root", required=True, type=Path)
    actions = vault.add_subparsers(dest="action", required=True)
    begin = actions.add_parser("init", help="初始化保管仓以及档案管理员")
    begin.add_argument("curator", type=IDENTIFIER)
    for name, action in ACTIONS.items():
        parser = actions.add_parser(name, help=action.title)
        WHO.add(parser)
        for flag in action.args:
            flag.add(parser)
        parser.set_defaults(command=action)
    return root


def execute(args, now):
    if args.mode == "describe":
        return describe.produce(payload(args.input), args.source)
    if args.mode == "verify-index":
        return checkpoint.inspect(args.source, args.sha256)
    if args.mode == "verify-packet":
        return custody.verify(args.source, args.digest)
    if args.mode == "receiver":
        return receiver_station.dispatch(args, now)
    registry = Registry(args.root)
    vault = Vault(args.root)
    if args.action == "init":
        vault.initialize()
        registry.initialize()
        with registry.transaction(now) as desk:
            return staff.bootstrap(desk, args.curator)
    selected = args.command
    if selected.mode == "external":
        return selected.run(registry, vault, args, now)
    with registry.transaction(now, writable=selected.mode == "write") as desk:
        return selected.run(desk, vault, args)


def main(argv=None):
    os.umask(0o077)
    try:
        result = execute(parser().parse_args(argv), int(time.time()))
        print(c.serialize(result))
    except c.Error as exc:
        print(c.serialize(exc.result()), file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error):
        result = c.Error("local_io", "本地目录、数据库或文件操作未完成")
        print(c.serialize(result.result()), file=sys.stderr)
        return 1
    return 0
