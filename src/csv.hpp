// csv.hpp — passwords as browsers and other managers hand them out: a table with a first line of names.
#pragma once
#include "kdbx.hpp"

namespace lk {
inline QList<QStringList> csvRows(const QString& t) {
    QList<QStringList> rows;
    QStringList row;
    QString cell;
    bool quoted = false, any = false;
    auto endCell = [&] { row.append(cell); cell.clear(); };
    auto endRow = [&] { if (any || !row.isEmpty()) { endCell(); rows.append(row); } row.clear(); any = false; };
    for (qsizetype i = 0; i < t.size(); ++i) {
        const QChar c = t[i];
        if (quoted) { if (c == '"') { if (i + 1 < t.size() && t[i + 1] == '"') { cell += '"'; ++i; } else quoted = false; } else cell += c; continue; }
        if (c == '"' && cell.isEmpty()) quoted = any = true;
        else if (c == ',') { endCell(); any = true; }
        else if (c == '\n') endRow();
        else if (c != '\r') { cell += c; any = true; }
    }
    if (quoted) throw Error("the table is damaged (a quote never ends)");
    endRow();
    return rows;
}
struct Incoming { QString group; QMap<QString, QString> fields; };
inline QList<Incoming> fromCsv(QByteArray data) {
    if (data.startsWith("\xef\xbb\xbf")) data.remove(0, 3);
    const QList<QStringList> rows = csvRows(QString::fromUtf8(data));
    if (rows.isEmpty()) throw Error("the table is empty");
    static const QMap<QString, QString> known{{"name", "Title"}, {"title", "Title"}, {"url", "URL"}, {"login_uri", "URL"}, {"username", "UserName"}, {"user name", "UserName"}, {"login_username", "UserName"}, {"login", "UserName"},
        {"password", "Password"}, {"login_password", "Password"}, {"note", "Notes"}, {"notes", "Notes"}, {"extra", "Notes"}, {"totp", "otp"}, {"otpauth", "otp"}, {"login_totp", "otp"}, {"group", "/"}, {"folder", "/"}, {"grouping", "/"}};
    QStringList as;
    for (const QString& h : rows[0]) as.append(known.value(h.trimmed().toLower()));
    if (!as.contains("Password")) throw Error("the table has no column of passwords (its first line names the columns)");
    QList<Incoming> out;
    for (qsizetype r = 1; r < rows.size(); ++r) {
        Incoming in;
        for (qsizetype c = 0; c < std::min(rows[r].size(), as.size()); ++c) {
            if (as[c].isEmpty() || rows[r][c].isEmpty()) continue;
            if (as[c] == "/") in.group = rows[r][c].startsWith("Root/") ? rows[r][c].mid(5) : rows[r][c] == "Root" ? QString() : rows[r][c]; else in.fields[as[c]] = rows[r][c];
        }
        if (in.fields.isEmpty()) continue;
        if (!in.fields.contains("Title")) in.fields["Title"] = QUrl(in.fields.value("URL")).host();
        out.append(in);
    }
    return out;
}
}  // namespace lk
