import logging
import re
from pathlib import Path
from urllib.parse import urlparse

from telegram import Chat, ChatMember, Message, MessageEntity, Update
from telegram.constants import ParseMode
from telegram.error import BadRequest
from telegram.ext import ContextTypes

from bot.constants import COMPOUND_EXTENSIONS, DEFAULT_BLOCKED_EXTENSIONS
from bot.safe_browsing import check_urls
from bot.storage import (
    add_allowed_group,
    add_blocked,
    add_unblocked,
    get_allowed_groups,
    get_chat_settings,
    remove_allowed_group,
)
from config import CUSTOM_EXTENSIONS, GOOGLE_SAFE_BROWSING_API_KEY, OWNER_ID

_URL_RE = re.compile(r"https?://[^\s<>\"{}|\\^`\[\]]+")


def _entity_text(text: str, entity: MessageEntity) -> str | None:
    utf16 = text.encode("utf-16-le")
    start = entity.offset * 2
    end = start + entity.length * 2
    if start < 0 or end > len(utf16):
        return None
    return utf16[start:end].decode("utf-16-le")

logger = logging.getLogger(__name__)


def _chat_label(chat: Chat) -> str:
    return chat.title or chat.full_name or str(chat.id)


def _extract_extension(filename: str) -> str | None:
    name = filename.lower()
    for compound in COMPOUND_EXTENSIONS:
        if name.endswith(compound):
            return compound
    suffix = Path(name).suffix
    return suffix if suffix else None


def _url_extension(url: str) -> str | None:
    path = urlparse(url).path.lower()
    if not path:
        return None
    for compound in COMPOUND_EXTENSIONS:
        if path.endswith(compound):
            return compound
    suffix = Path(path).suffix
    return suffix if suffix else None


def _collect_urls(message: Message) -> list[str]:
    urls: dict[str, None] = {}

    for entity in list(message.entities or []) + list(message.caption_entities or []):
        if entity.type == MessageEntity.TEXT_LINK and entity.url:
            urls[entity.url] = None
        elif entity.type == MessageEntity.URL:
            text = message.text or message.caption or ""
            extracted = _entity_text(text, entity)
            if extracted:
                urls[extracted] = None

    for text in (message.text, message.caption):
        if text:
            for match in _URL_RE.finditer(text):
                urls[match.group(0)] = None

    return list(urls.keys())


_THREAT_KHMER: dict[str, str] = {
    "MALWARE": "មេរោគ",
    "SOCIAL_ENGINEERING": "បន្លំ",
    "UNWANTED_SOFTWARE": "កម្មវិធីមិនចង់បាន",
    "POTENTIALLY_HARMFUL_APPLICATION": "កម្មវិធីគ្រោះថ្នាក់",
}


async def _handle_unsafe_urls(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    unsafe: dict[str, list[str]],
) -> None:
    if not unsafe:
        return

    lines = [
        "ការព្រមាន៖ បានរកឃើញតំណភ្ជាប់គួរឲ្យសង្ស័យ \\(ព័ត៌មានពី Google\\)",
        "",
    ]
    for url, threat_types in unsafe.items():
        lines.append(f"• `{_escape_md(url)}` — មេរោគ ឬ link បោកប្រាស់")

    message = update.effective_message
    if message:
        await message.reply_text(
            "\n".join(lines), parse_mode=ParseMode.MARKDOWN_V2,
        )


def _normalize_extension(raw: str) -> str:
    ext = raw.strip().lower()
    if not ext.startswith("."):
        ext = "." + ext
    return ext


def _effective_blocked(chat_id: int) -> set[str]:
    settings = get_chat_settings(chat_id)
    blocked = set(settings.get("blocked", []))
    unblocked = set(settings.get("unblocked", []))

    effective = DEFAULT_BLOCKED_EXTENSIONS.copy()
    if CUSTOM_EXTENSIONS:
        effective = CUSTOM_EXTENSIONS.copy()
    effective |= blocked
    effective -= unblocked
    return effective


def _escape_md(text: str) -> str:
    for char in ("_", "*", "[", "]", "(", ")", "~", "`", ">", "#", "+", "-", "=", "|", "{", "}", ".", "!"):
        text = text.replace(char, "\\" + char)
    return text


def _user_label(update: Update) -> str:
    user = update.effective_user
    if not user:
        msg = update.effective_message
        user = msg.from_user if msg else None
    if not user:
        return "unknown"
    return f"@{user.username}" if user.username else user.full_name


def _is_owner(update: Update) -> bool:
    user = update.effective_user
    return user is not None and user.id == OWNER_ID


def _is_allowed_chat(update: Update) -> bool:
    chat = update.effective_chat
    if chat.type == "private":
        return True
    allowed = get_allowed_groups()
    return chat.id in allowed or _is_owner(update)


async def _is_admin(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    chat = update.effective_chat
    user = update.effective_user
    if not user:
        return False
    if chat.type == "private":
        return True
    member = await chat.get_member(user.id)
    return member.status in (ChatMember.OWNER, ChatMember.ADMINISTRATOR)


async def _can_delete(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    chat = update.effective_chat
    if chat.type == "private":
        return False
    bot_member = await chat.get_member(context.bot.id)
    return hasattr(bot_member, "can_delete_messages") and bot_member.can_delete_messages


async def _handle_violation(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    item_name: str,
    ext: str,
) -> None:
    message = update.effective_message
    chat = update.effective_chat
    chat_id = chat.id
    user = update.effective_user or (message.from_user if message else None)
    user_id = user.id if user else "unknown"
    user_name = _escape_md(_user_label(update))

    if await _can_delete(update, context):
        try:
            await message.delete()
            logger.info(
                "Deleted message from user %s in %s (%d) — %s (%s)",
                user_id, _chat_label(chat), chat_id, item_name, ext,
            )
            await context.bot.send_message(
                chat_id=chat_id,
                text=f"បានលុបសារពី {user_name} — ប្រភេទឯកសារត្រូវបានហាមឃាត់៖ `{ext}`",
                parse_mode=ParseMode.MARKDOWN_V2,
            )
            return
        except BadRequest as exc:
            logger.error(
                "Delete failed for message %d in %s (%d): %s",
                message.message_id, _chat_label(chat), chat_id, exc,
            )

    logger.warning(
        "Reply-warning sent for %s (%s) from user %s in %s (%d)",
        item_name, ext, user_id, _chat_label(chat), chat_id,
    )
    await message.reply_text(
        f"ការព្រមាន៖ បានរកឃើញឯកសារគួរឲ្យសង្ស័យ `{_escape_md(ext)}` ពី {user_name}",
        parse_mode=ParseMode.MARKDOWN_V2,
    )


async def scan_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    if not message:
        return

    chat = update.effective_chat
    chat_id = chat.id

    if chat.type != "private":
        allowed = get_allowed_groups()
        if chat_id not in allowed and not _is_owner(update):
            return

    user = update.effective_user or (message.from_user if message else None)
    user_id = user.id if user else "unknown"

    logger.info(
        "Scanning message %d from user %s in %s (%d)",
        message.message_id, user_id, _chat_label(chat), chat_id,
    )

    blocked = _effective_blocked(chat_id)

    attachments = (
        ("document", message.document),
        ("video", message.video),
        ("audio", message.audio),
        ("animation", message.animation),
    )
    for att_type, attachment in attachments:
        if attachment:
            file_name = getattr(attachment, "file_name", None)
            logger.info(
                "Found %s attachment: file_name=%s, mime_type=%s",
                att_type, file_name, getattr(attachment, "mime_type", None),
            )
            if file_name:
                ext = _extract_extension(file_name)
                if ext and ext in blocked:
                    logger.warning(
                        "Detected %s (%s) from user %s in %s (%d)",
                        file_name, ext, user_id,
                        _chat_label(chat), chat_id,
                    )
                    await _handle_violation(update, context, file_name, ext)
                    return

    urls = _collect_urls(message)
    if urls:
        logger.info("Collected %d URL(s) to scan", len(urls))
    for url in urls:
        ext = _url_extension(url)
        if ext and ext in blocked:
            logger.warning(
                "Detected URL %s (%s) from user %s in %s (%d)",
                url, ext, user_id,
                _chat_label(chat), chat_id,
            )
            await _handle_violation(update, context, url, ext)
            return

    if urls and GOOGLE_SAFE_BROWSING_API_KEY:
        unsafe = await check_urls(GOOGLE_SAFE_BROWSING_API_KEY, urls)
        if unsafe:
            logger.warning(
                "Safe Browsing flagged %d URL(s) from user %s in %s (%d): %s",
                len(unsafe), user_id, _chat_label(chat), chat_id,
                ", ".join(unsafe.keys()),
            )
            await _handle_unsafe_urls(update, context, unsafe)
        else:
            logger.info(
                "Safe Browsing: all %d URL(s) clean from user %s in %s (%d)",
                len(urls), user_id, _chat_label(chat), chat_id,
            )


async def cmd_ping(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_allowed_chat(update):
        return
    chat = update.effective_chat
    logger.info("Ping from user %s in %s (%d)", _user_label(update), _chat_label(chat), chat.id)
    await update.message.reply_text("ប្រព័ន្ធដំណើរការ")


async def cmd_block(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_allowed_chat(update):
        return
    chat = update.effective_chat
    chat_id = chat.id
    user = update.effective_user

    if not user or not await _is_admin(update, context):
        logger.warning(
            "Non-admin user %s attempted /block in %s (%d)",
            user.id if user else "unknown", _chat_label(chat), chat_id,
        )
        await update.message.reply_text("មានតែអ្នកគ្រប់គ្រងទេដែលអាចប្រើពាក្យបញ្ជានេះបាន។")
        return

    if not context.args:
        await update.message.reply_text(
            "របៀបប្រើ៖ `/block <file_extension>`\nឧទាហរណ៍៖ `/block zip`",
            parse_mode=ParseMode.MARKDOWN_V2,
        )
        return

    ext = _normalize_extension(context.args[0])
    add_blocked(chat_id, ext)
    logger.info(
        "User %d blocked %s in %s (%d)",
        user.id, ext, _chat_label(chat), chat_id,
    )
    await update.message.reply_text(
        f"បានហាមឃាត់ `{_escape_md(ext)}` នៅក្នុងក្រុមនេះ។",
        parse_mode=ParseMode.MARKDOWN_V2,
    )


async def cmd_unblock(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_allowed_chat(update):
        return
    chat = update.effective_chat
    chat_id = chat.id
    user = update.effective_user

    if not user or not await _is_admin(update, context):
        logger.warning(
            "Non-admin user %s attempted /unblock in %s (%d)",
            user.id if user else "unknown", _chat_label(chat), chat_id,
        )
        await update.message.reply_text("មានតែអ្នកគ្រប់គ្រងទេដែលអាចប្រើពាក្យបញ្ជានេះបាន។")
        return

    if not context.args:
        await update.message.reply_text(
            "របៀបប្រើ៖ `/unblock <file_extension>`\nឧទាហរណ៍៖ `/unblock zip`",
            parse_mode=ParseMode.MARKDOWN_V2,
        )
        return

    ext = _normalize_extension(context.args[0])
    add_unblocked(chat_id, ext)
    logger.info(
        "User %d unblocked %s in %s (%d)",
        user.id, ext, _chat_label(chat), chat_id,
    )
    await update.message.reply_text(
        f"បានដោះហាមឃាត់ `{_escape_md(ext)}` នៅក្នុងក្រុមនេះ។",
        parse_mode=ParseMode.MARKDOWN_V2,
    )


async def cmd_listblocked(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_allowed_chat(update):
        return
    chat_id = update.effective_chat.id
    settings = get_chat_settings(chat_id)
    unblocked: list[str] = settings.get("unblocked", [])

    effective = _effective_blocked(chat_id)
    compact = context.args and context.args[0] == "compact"

    if compact:
        text = (
            f"*បញ្ជីហាមឃាត់សកម្ម៖* {len(effective)} ផ្នែកបន្ថែម\n"
            f"*បានដោះហាមឃាត់៖* {len(unblocked)}"
        )
    else:
        active_str = (
            ", ".join(f"`{_escape_md(e)}`" for e in sorted(effective))
            if effective
            else "គ្មាន"
        )
        unblocked_str = (
            ", ".join(f"`{_escape_md(e)}`" for e in sorted(unblocked))
            if unblocked
            else "គ្មាន"
        )
        text = (
            f"*បញ្ជីហាមឃាត់សកម្ម \\({len(effective)}\\)៖*\n{active_str}\n\n"
            f"*បានដោះហាមឃាត់ \\({len(unblocked)}\\)៖*\n{unblocked_str}"
        )

    await update.message.reply_text(text, parse_mode=ParseMode.MARKDOWN_V2)


async def cmd_id(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_allowed_chat(update):
        return
    chat = update.effective_chat
    user = update.effective_user
    lines = [
        f"Chat ID: `{chat.id}`",
        f"Chat type: `{chat.type}`",
    ]
    if user:
        lines.append(f"Your user ID: `{user.id}`")
    await update.message.reply_text(
        "\n".join(lines), parse_mode=ParseMode.MARKDOWN_V2,
    )


async def cmd_allowgroup(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_allowed_chat(update):
        return
    if not _is_owner(update):
        logger.warning(
            "Non-owner %s attempted /allowgroup in %s (%d)",
            _user_label(update), _chat_label(update.effective_chat), update.effective_chat.id,
        )
        await update.message.reply_text("មានតែម្ចាស់ប្រព័ន្ធទេដែលអាចប្រើពាក្យបញ្ជានេះបាន។")
        return

    chat = update.effective_chat
    args = context.args

    if args:
        try:
            target_id = int(args[0])
        except ValueError:
            await update.message.reply_text("សូមបញ្ចូលលេខសម្គាល់ក្រុមត្រឹមត្រូវ។")
            return
    else:
        if chat.type == "private":
            await update.message.reply_text(
                "របៀបប្រើ៖ `/allowgroup <group\\_id>`",
                parse_mode=ParseMode.MARKDOWN_V2,
            )
            return
        target_id = chat.id

    add_allowed_group(target_id)
    logger.info("Owner allowed group %d", target_id)
    await update.message.reply_text(
        f"បានអនុញ្ញាតក្រុម `{target_id}` ឲ្យប្រើប្រាស់ប្រព័ន្ធ។",
        parse_mode=ParseMode.MARKDOWN_V2,
    )


async def cmd_removegroup(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_allowed_chat(update):
        return
    if not _is_owner(update):
        logger.warning(
            "Non-owner %s attempted /removegroup in %s (%d)",
            _user_label(update), _chat_label(update.effective_chat), update.effective_chat.id,
        )
        await update.message.reply_text("មានតែម្ចាស់ប្រព័ន្ធទេដែលអាចប្រើពាក្យបញ្ជានេះបាន។")
        return

    chat = update.effective_chat
    args = context.args

    if args:
        try:
            target_id = int(args[0])
        except ValueError:
            await update.message.reply_text("សូមបញ្ចូលលេខសម្គាល់ក្រុមត្រឹមត្រូវ។")
            return
    else:
        if chat.type == "private":
            await update.message.reply_text(
                "របៀបប្រើ៖ `/removegroup <group\\_id>`",
                parse_mode=ParseMode.MARKDOWN_V2,
            )
            return
        target_id = chat.id

    remove_allowed_group(target_id)
    logger.info("Owner removed group %d", target_id)
    await update.message.reply_text(
        f"បានដកក្រុម `{target_id}` ចេញពីបញ្ជីអនុញ្ញាត។",
        parse_mode=ParseMode.MARKDOWN_V2,
    )


async def cmd_listgroups(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_allowed_chat(update):
        return
    if not _is_owner(update):
        await update.message.reply_text("មានតែម្ចាស់ប្រព័ន្ធទេដែលអាចប្រើពាក្យបញ្ជានេះបាន។")
        return

    groups = get_allowed_groups()
    if not groups:
        await update.message.reply_text("មិនទាន់មានក្រុមណាត្រូវបានអនុញ្ញាតទេ។")
        return

    lines = ["*ក្រុមដែលបានអនុញ្ញាត៖*"]
    for gid in sorted(groups):
        lines.append(f"• `{gid}`")
    await update.message.reply_text(
        "\n".join(lines), parse_mode=ParseMode.MARKDOWN_V2,
    )


async def cmd_checklink(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not _is_allowed_chat(update):
        return
    if not _is_owner(update):
        await update.message.reply_text("មានតែម្ចាស់ប្រព័ន្ធទេដែលអាចប្រើពាក្យបញ្ជានេះបាន។")
        return

    if not GOOGLE_SAFE_BROWSING_API_KEY:
        await update.message.reply_text("Safe Browsing API key មិនត្រូវបានកំណត់រចនាសម្ព័ន្ធទេ។")
        return

    if not context.args:
        await update.message.reply_text(
            "របៀបប្រើ៖ `/checklink <url>`",
            parse_mode=ParseMode.MARKDOWN_V2,
        )
        return

    url = context.args[0]
    logger.info("checklink: checking %s", url)

    result = await check_urls(GOOGLE_SAFE_BROWSING_API_KEY, [url])
    if result:
        threats = result.get(url, [])
        await update.message.reply_text(
            f"⚠️ `{_escape_md(url)}` ត្រូវបានដាក់ទង់៖ {', '.join(threats)}",
            parse_mode=ParseMode.MARKDOWN_V2,
        )
    else:
        await update.message.reply_text(
            f"✅ `{_escape_md(url)}` គឺស្អាត \\(មិនត្រូវបានដាក់ទង់\\)",
            parse_mode=ParseMode.MARKDOWN_V2,
        )
