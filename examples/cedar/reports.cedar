permit (
    principal == User::"alice",
    action == Action::"send_report",
    resource == Server::"lab"
) when {
    context.audience == "reports" && context.session == "session-A"
};
