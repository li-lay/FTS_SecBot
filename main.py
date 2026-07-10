import logging
import traceback

from telegram.ext import Application, CommandHandler, MessageHandler, filters

from bot.constants import DEFAULT_BLOCKED_EXTENSIONS
from bot.handlers import (
    cmd_allowgroup,
    cmd_block,
    cmd_id,
    cmd_checklink,
    cmd_listblocked,
    cmd_listgroups,
    cmd_ping,
    cmd_removegroup,
    cmd_unblock,
    scan_message,
)
from bot.logging_config import setup_logging
from bot.storage import get_allowed_groups
from config import CUSTOM_EXTENSIONS, OWNER_ID, get_bot_token

logger = logging.getLogger(__name__)


async def error_handler(update: object, context: object) -> None:
    logger.error(
        "Unhandled error: %s\n%s",
        context.error,
        "".join(
            traceback.format_exception(
                type(context.error),
                context.error,
                context.error.__traceback__,
            )
        ),
    )


def main() -> None:
    setup_logging()
    logger.info("Starting bot...")

    logger.info("Owner ID: %d", OWNER_ID)

    if CUSTOM_EXTENSIONS:
        logger.info(
            "Loaded %d custom extensions from MALICIOUS_EXTENSIONS env var: %s",
            len(CUSTOM_EXTENSIONS),
            ", ".join(sorted(CUSTOM_EXTENSIONS)),
        )
    else:
        logger.info(
            "Using %d default blocked extensions: %s",
            len(DEFAULT_BLOCKED_EXTENSIONS),
            ", ".join(sorted(DEFAULT_BLOCKED_EXTENSIONS)),
        )

    allowed = len(get_allowed_groups())
    logger.info("Allowed groups: %d", allowed)

    app = Application.builder().token(get_bot_token()).build()

    app.add_handler(CommandHandler("ping", cmd_ping))
    app.add_handler(CommandHandler("id", cmd_id))
    app.add_handler(CommandHandler("block", cmd_block))
    app.add_handler(CommandHandler("unblock", cmd_unblock))
    app.add_handler(CommandHandler("listblocked", cmd_listblocked))
    app.add_handler(CommandHandler("list", cmd_listblocked))
    app.add_handler(CommandHandler("allowgroup", cmd_allowgroup))
    app.add_handler(CommandHandler("removegroup", cmd_removegroup))
    app.add_handler(CommandHandler("listgroups", cmd_listgroups))
    app.add_handler(CommandHandler("checklink", cmd_checklink))
    app.add_handler(MessageHandler(filters.ALL & ~filters.COMMAND, scan_message))

    app.add_error_handler(error_handler)

    logger.info("Bot is running — polling for updates")
    app.run_polling()


if __name__ == "__main__":
    main()
