// widgets.hpp — the few things LOCKET draws by itself: a key's crystal, the noise as it runs, a hexagram.
#pragma once
#include "noise.hpp"
#include "theme.hpp"

#include <QPainter>
#include <QPainterPath>
#include <QWidget>

#include <numeric>

namespace ui {

// A crystal from a fingerprint: the same one always looks the same, two rarely alike. A picture to tell things apart at
// a glance; the fingerprint is what to compare.
class Crystal : public QWidget {
public:
    QColor ink = Qt::white, facet = Qt::gray;
    explicit Crystal(QWidget* p = nullptr) : QWidget(p) { setFixedSize(46, 60); setAttribute(Qt::WA_TransparentForMouseEvents); }
    void setOf(const QString& fp) { m_fp = fp.startsWith("SHA256:") ? fp.mid(7) : fp; update(); }
protected:
    void paintEvent(QPaintEvent*) override {
        if (m_fp.isEmpty()) return;
        QPainter g(this);
        g.setRenderHint(QPainter::Antialiasing);
        auto h = [&](int i) { const qsizetype n = m_fp.size(); const int a = m_fp[(i * 2) % n].unicode(), b = m_fp[(i * 2 + 1) % n].unicode(); return ((a * 31 + b * 17 + i * 13) % 97) / 96.0; };
        const double w = width(), t = height(), cx = w / 2;
        const QPointF tip(cx + (h(0) - .5) * w * .3, 2), foot(cx + (h(1) - .5) * w * .4, t - 2), core(cx + (h(27) - .5) * w * .3, t * (.35 + h(28) * .3));
        const int n = 2 + qRound(h(2) * 2);
        QList<QPointF> west, east;
        for (int i = 0; i < n; ++i) {
            const double at = (i + 1.0) / (n + 1);
            west.append({2 + h(3 + i) * w * .28, 2 + at * (t - 4) + (h(9 + i) - .5) * 6});
            east.append({w - 2 - h(15 + i) * w * .28, 2 + at * (t - 4) + (h(21 + i) - .5) * 6});
        }
        g.setPen(QPen(facet, 1, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        g.drawPolyline(QPolygonF{tip, core, foot});
        g.drawPolyline(QPolygonF{west[n / 2], core, east[(n - 1) / 2]});
        g.setPen(QPen(ink, 1.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        QPolygonF out{tip};
        for (const QPointF& p : east) out << p;
        out << foot;
        for (int i = n - 1; i >= 0; --i) out << west[i];
        g.drawPolygon(out);
    }
private:
    QString m_fp;
};

class Trace : public QWidget {
public:
    QColor ink = Qt::white, grid = Qt::gray;
    QByteArray sample;
    std::array<int, 16> spread{};
    explicit Trace(QWidget* p = nullptr) : QWidget(p) { setMinimumHeight(170); }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter g(this);
        g.setRenderHint(QPainter::Antialiasing);
        const double barsW = 96, w = width() - barsW - 16, h = height();
        g.setPen(QPen(grid, 1));
        for (int i = 0; i <= 4; ++i) g.drawLine(QPointF(0, .5 + i * (h - 1) / 4), QPointF(w, .5 + i * (h - 1) / 4));
        g.setPen(QPen(ink, 1.2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        const qsizetype n = std::min<qsizetype>(sample.size(), 220);
        QPolygonF line;
        for (qsizetype i = 0; i < n; ++i) line << QPointF(double(i) * w / double(std::max<qsizetype>(1, n - 1)), 3 + (h - 6) * (1 - static_cast<unsigned char>(sample[sample.size() - n + i]) / 255.0));
        g.drawPolyline(line);
        // how often each sixteenth of the range came up; the line is where all would be if the source were even
        const int all = std::accumulate(spread.begin(), spread.end(), 0);
        if (!all) return;
        const double x0 = w + 16, step = barsW / 16, even = all / 16.0;
        for (int i = 0; i < 16; ++i) { const double b = std::min(1.0, spread[size_t(i)] / (even * 2)) * (h - 2); g.fillRect(QRectF(x0 + i * step, h - b, step - 1.5, b), i % 2 ? grid : QColor(apptheme::mix(grid.name(), ink.name(), .15))); }
        g.setPen(QPen(ink, 1, Qt::DashLine));
        g.drawLine(QPointF(x0, h / 2), QPointF(x0 + barsW, h / 2));
    }
};

class Hexagram : public QWidget {
public:
    QColor ink = Qt::white, change = Qt::red;
    noise::Cast cast;
    explicit Hexagram(QWidget* p = nullptr) : QWidget(p) { setFixedSize(92, 104); }
protected:
    void paintEvent(QPaintEvent*) override {
        if (!cast.done) return;
        QPainter g(this);
        const double w = width();
        for (int l = 0; l < 6; ++l) {
            const int v = cast.lines[size_t(l)];
            const double y = height() - 12 - l * 17;
            const QColor c = v == 6 || v == 9 ? change : ink;
            if (v == 7 || v == 9) g.fillRect(QRectF(0, y, w, 7), c);
            else { g.fillRect(QRectF(0, y, w * .43, 7), c); g.fillRect(QRectF(w * .57, y, w * .43, 7), c); }
        }
    }
};

}  // namespace ui
