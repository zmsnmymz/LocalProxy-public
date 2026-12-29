// The window delegates every operation to the installed CLI. No network client,
// controller token, configuration reader or background component lives here.
#include <QtWidgets>
#include <cmath>
#include <functional>

using Object = QJsonObject;
using Callback = std::function<void(bool,const QByteArray&)>;

static QString bytes(double n) {
    if (!std::isfinite(n) || n < 0) return "—";
    static const QStringList unit{"B", "KiB", "MiB", "GiB", "TiB"};
    int i=0;
    while (n >= 1024 && i < unit.size()-1) { n/=1024; ++i; }
    return QString::number(n,'f', i == 0 || n >= 100 ? 0 : 1) + " " + unit[i];
}

static QString route(const QString &key) {
    static const QMap<QString,QString> names{
        {"DIRECT","直连"}, {"LP-GAME","游戏"}, {"其他","其他"}, {"LP-AI","智能助手"}, {"LP-WEB","网页"},
        {"LP-DOWNLOAD","下载"}, {"REJECT","阻止"}, {"auto","自动选择"}};
    static const QRegularExpression node("^N[0-9]{1,4}$");
    if (node.match(key).hasMatch()) return "节点 " + key.mid(1);
    return names.value(key, "—");
}

static QString category(const QString &kind) {
    auto key = kind.toUpper().remove('-');
    static const QMap<QString,QString> names{
        {"DOMAINSUFFIX","域名后缀"}, {"DOMAIN","精确域名"}, {"DOMAINKEYWORD","域名关键词"},
        {"DOMAINREGEX","域名正则"}, {"IPCIDR","地址段"}, {"IPCIDR6","地址段"},
        {"INNAME","入口"}, {"PROCESS","进程"}, {"NETWORK","网络"}, {"OR","组合规则"}, {"PROCESSNAME","进程名"}, {"PROCESSPATH","进程路径"}, {"MATCH","默认规则"},
        {"GEOIP","地区"}, {"GEOSITE","站点集合"}, {"RULESET","规则集"}, {"AND","组合规则"}};
    return names.value(key,"其他");
}

static QLabel *label(const QString &text, const QString &style="", bool wrap=false) {
    auto *w = new QLabel;
    w->setTextFormat(Qt::PlainText);
    w->setText(text);
    w->setObjectName(style);
    w->setWordWrap(wrap);
    return w;
}

static QVBoxLayout *card(QLayout *where, const QString &title="") {
    auto *frame = new QFrame;
    frame->setObjectName("card");
    auto *v = new QVBoxLayout(frame);
    v->setContentsMargins(19,15,19,15);
    v->setSpacing(7);
    where->addWidget(frame);
    if (!title.isEmpty()) v->addWidget(label(title,"section"));
    return v;
}

static QHBoxLayout *row(QVBoxLayout *layout) {
    auto *r = new QHBoxLayout;
    r->setSpacing(12);
    layout->addLayout(r);
    return r;
}

class LinePicker : public QComboBox {
    void paintEvent(QPaintEvent *e) override {
        QComboBox::paintEvent(e);
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(QPen(palette().color(QPalette::Text), 1.5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        p.translate(width()-16, height()/2);
        p.drawPolyline(QPolygon{{-4,-2},{0,2},{4,-2}});
    }
};

class Traffic : public QWidget {
    QVector<QPointF> points;
public:
    Traffic() { setMinimumHeight(68); setSizePolicy(QSizePolicy::Preferred,QSizePolicy::Expanding); }
    void clear() { points.clear(); update(); }
    void add(double down, double up) {
        points.append({down, up});
        if (points.size()>48) points.removeFirst();
        update();
    }
protected:
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        double peak=1;
        for (auto pt : points) peak=std::max({peak, pt.x(), pt.y()});
        const int floor=height()-3;
        auto grid=palette().color(QPalette::WindowText);
        grid.setAlpha(26);
        p.setPen(QPen(grid,1,Qt::DashLine));
        for(int i=0;i<=3;++i) p.drawLine(0,3+(floor-3)*i/3,width(),3+(floor-3)*i/3);
        if (points.isEmpty()) {
            p.setPen(palette().color(QPalette::PlaceholderText));
            p.drawText(rect(), Qt::AlignCenter, "等待流量采样");
            return;
        }
        for (int k=0;k<=1;++k) {
            const QColor ink(k ? "#089B87" : "#4D86F7");
            QPolygonF poly;
            int x = 48 - points.size();
            for(auto pt: points) {
                double y = k ? pt.y() : pt.x();
                poly << QPointF(2+(width()-5)*x++/47., floor-(floor-8)*y/peak);
            }
            QLinearGradient fill(0,0,0,height());
            QColor c = ink;
            c.setAlpha(58); fill.setColorAt(0,c);
            c.setAlpha(2); fill.setColorAt(1,c);
            auto face=poly;
            face << QPointF(poly.last().x(),floor) << QPointF(poly.first().x(),floor);
            p.setPen(Qt::NoPen); p.setBrush(fill); p.drawPolygon(face);
            p.setPen(QPen(ink,2)); p.drawPolyline(poly);
            p.setBrush(ink); p.drawEllipse(poly.last(),2,2);
        }
    }
};

class Window : public QWidget {
    QString entry;
    QStackedWidget *pages = new QStackedWidget;
    QLabel *stamp=label("正在读取","muted"), *notice=label("","muted",true);
    QLabel *mainState=label("—","metric"), *guardState=label("—","metric"), *auxState=label("—","metric");
    QLabel *memory=label("—","muted"), *guardDetail=label("—","muted"), *auxDetail=label("按需启用","muted");
    QLabel *down=label("—","download"), *up=label("—","upload"), *total=label("—","muted");
    QLabel *hitCount=label("—","muted"), *rules=label("","muted");
    Traffic *chart = new Traffic;
    QTableWidget *hits=nullptr, *nodes=nullptr;
    QLineEdit *domain=new QLineEdit, *process=new QLineEdit;
    QPlainTextEdit *answer=new QPlainTextEdit, *history=new QPlainTextEdit;
    QPushButton *start=nullptr, *stop=nullptr, *testAll=nullptr, *recover=nullptr, *resumeButton=nullptr;
    struct Selector { QComboBox *options; QLabel *active; QPushButton *apply; QString current; };
    QMap<QString,Selector> groups;
    QElapsedTimer sample;
    double lastIn=-1, lastOut=-1;
    bool fetching=false, busy=false, control=false;
    int revision=0;

    QPushButton *button(QString name, std::function<void()> fn, QString style="") {
        auto *b = new QPushButton(name);
        b->setObjectName(style);
        b->setCursor(Qt::PointingHandCursor);
        connect(b,&QPushButton::clicked,this,[fn]{ fn(); });
        return b;
    }

    QVBoxLayout *page() {
        auto *scroll = new QScrollArea;
        auto *content = new QWidget;
        content->setObjectName("surface");
        content->setMinimumWidth(605);
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setWidget(content);
        pages->addWidget(scroll);
        auto *v = new QVBoxLayout(content);
        v->setSpacing(14); v->setContentsMargins(22,17,22,15);
        return v;
    }

    static QTableWidget *table(QVBoxLayout *layout, QStringList columns) {
        auto *t=new QTableWidget(0, columns.size());
        t->setHorizontalHeaderLabels(columns);
        t->verticalHeader()->hide();
        t->verticalHeader()->setDefaultSectionSize(32);
        t->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        t->horizontalHeader()->setHighlightSections(false);
        t->setSelectionMode(QAbstractItemView::NoSelection);
        t->setFocusPolicy(Qt::NoFocus);
        t->setEditTriggers(QAbstractItemView::NoEditTriggers);
        t->setShowGrid(false);
        t->setFrameShape(QFrame::NoFrame);
        t->setMinimumHeight(118);
        layout->addWidget(t);
        return t;
    }

    static void put(QTableWidget *t,int line,const QStringList &values) {
        for(int col=0;col<values.size();++col) {
            auto *item=t->item(line,col);
            if (!item) {
                item = new QTableWidgetItem;
                item->setTextAlignment(Qt::AlignCenter);
                t->setItem(line,col,item);
            }
            item->setText(values[col]);
        }
    }

    void overview() {
        auto *v=page();
        auto *cards=row(v);
        auto summary=[&](QString title,QLabel *value,QLabel *detail) {
            auto *box=card(cards);
            box->addWidget(label(title,"muted"));
            box->addWidget(value);
            box->addWidget(detail);
            cards->setStretch(cards->count()-1,1);
        };
        summary("主入口  ·  10809",mainState,memory);
        summary("断网保护",guardState,guardDetail);
        summary("独立入口  ·  17890",auxState,auxDetail);
        auto *flow=card(v);
        auto *speed=row(flow);
        speed->addWidget(label("实时流量","section"));
        speed->addSpacing(5); speed->addWidget(down); speed->addWidget(up); speed->addStretch();
        flow->addWidget(chart,1);
        flow->addWidget(total);
        v->setStretch(1,4);
        auto *live=card(v);
        auto *head=row(live);
        head->addWidget(label("当前规则命中","section"));
        head->addStretch(); head->addWidget(hitCount);
        hits=table(live,{"应用类型","匹配规则","去向","连接数"});
        v->setStretch(2,5);
    }

    void routes() {
        auto *v=page();
        auto *group=card(v,"主入口线路");
        group->addWidget(label("每组可单独选择。自动选择会按线路策略切换，手动指定只影响该组。","muted",true));
        for (const QString id : {"LP-AI","LP-WEB","LP-DOWNLOAD"}) {
            auto *r=row(group);
            auto *pick=new LinePicker;
            auto *active=label("—","muted");
            auto *apply=button("应用",[this,id]{
                auto value=groups[id].options->currentData().toString();
                if (!value.isEmpty()) run({"select",id,value},"切换线路");
            });
            apply->setEnabled(false);
            groups.insert(id,{pick,active,apply,{}});
            connect(pick,&QComboBox::currentIndexChanged,this,[this,id]{
                auto &g=groups[id];
                g.apply->setEnabled(control && g.options->currentIndex()>=0 &&
                                    g.options->currentData().toString()!=g.current);
            });
            auto *name=label(route(id),"strong");
            name->setMinimumWidth(95);
            r->addWidget(name); r->addWidget(pick,2); r->addWidget(active,2); r->addWidget(apply);
        }
        auto *list=card(v);
        auto *line=row(list);
        line->addWidget(label("节点状态","section"));
        line->addStretch();
        line->addWidget(label("测速会发起网络请求","muted"));
        testAll=button("全部测速",[this]{ run({"speed","all"},"全部测速"); },"primary");
        testAll->setEnabled(false);
        line->addWidget(testAll);
        nodes=table(list,{"节点","协议","网络","状态","延迟","操作"});
        nodes->verticalHeader()->setDefaultSectionSize(42);
        v->setStretch(1,1);
    }

    void policy() {
        auto *v=page();
        auto *box=card(v);
        auto *head=row(box);
        head->addWidget(label("分流查询","section")); head->addStretch(); head->addWidget(rules);
        box->addWidget(label("按本地规则预览，不访问目标。实际去向还取决于应用是否使用代理。","muted",true));
        auto *r=row(box);
        domain->setPlaceholderText("域名或 IP 地址"); domain->setMaxLength(254);
        process->setPlaceholderText("进程名（可选）"); process->setMaxLength(64);
        r->addWidget(domain,3); r->addWidget(process,2);
        auto query=[this] {
            auto host=domain->text().trimmed(), name=process->text().trimmed();
            static const QRegularExpression hostRe(R"(^([A-Za-z0-9_][A-Za-z0-9_.-]*|[0-9A-Fa-f]*:[0-9A-Fa-f:.]+|\[[0-9A-Fa-f:.]+\])$)");
            static const QRegularExpression appRe(R"(^[A-Za-z0-9_][A-Za-z0-9_.+-]*$)");
            if (!hostRe.match(host).hasMatch() || (!name.isEmpty() && !appRe.match(name).hasMatch())) {
                answer->setPlainText("请填写裸域名或 IP 地址。进程名无需路径，请勿输入网址或账户信息。");
                return;
            }
            QStringList args{"explain",host};
            if (!name.isEmpty()) args << "--process" << name;
            run(args,"查询分流",answer);
        };
        r->addWidget(button("查询",query,"primary"));
        connect(domain,&QLineEdit::returnPressed,this,query);
        connect(process,&QLineEdit::returnPressed,this,query);
        auto *samples=row(box);
        samples->addWidget(label("试一试","muted"));
        for (const QString host : {"chatgpt.com","store.steampowered.com","bilibili.com"}) {
            samples->addWidget(button(host,[=]{domain->setText(host); query();},"link"));
        }
        samples->addStretch();
        auto *ports=card(v,"应用接入");
        ports->addWidget(label("本机 HTTP 或 SOCKS5     ·     常规 10809      下载 17891      游戏 17892","strong",true));
        ports->addWidget(label("请在应用内指定代理。域名及私网规则优先于进程规则。","muted",true));
        auto *result=card(v);
        auto *title=row(result);
        title->addWidget(label("判断依据","section")); title->addStretch();
        title->addWidget(button("进程与游戏接入说明",[this]{run({"process"},"读取接入说明",answer);}));
        answer->setReadOnly(true);
        answer->setPlaceholderText("查询后将在这里显示匹配规则和流量去向。");
        result->addWidget(answer);
        v->setStretch(2,1);
    }

    bool confirm(QString question, QString text, QString action) {
        QMessageBox dialog(QMessageBox::Warning,question,text,QMessageBox::NoButton,this);
        auto *ok=dialog.addButton(action,QMessageBox::AcceptRole);
        auto *cancel=dialog.addButton("取消",QMessageBox::RejectRole);
        dialog.setDefaultButton(cancel);
        dialog.exec();
        return dialog.clickedButton()==ok;
    }

    QLabel *uuState=label("待检查","strong"), *uuNote=label("","muted",true);
    QTableWidget *uuTable=nullptr;
    QPlainTextEdit *gameLog=new QPlainTextEdit;
    QPushButton *uuStart=nullptr, *uuProbe=nullptr;
    void checkUU() {
        if (busy || pages->currentIndex()!=3) return;
        busy=true; ++revision;
        pages->setEnabled(false);
        uuState->setText("正在检查…");
        invoke({"uu","status","--json"},12000,[this](bool ok,const QByteArray &output) {
            busy=false;
            pages->setEnabled(true);
            Object data=QJsonDocument::fromJson(output).object();
            bool known=ok && data.contains("ready"), ready=known && data["ready"].toBool();
            bool outside=false, open=false;
            uuTable->setRowCount(3);
            const QStringList titles{"Steam 客户端","Steam 网页进程","已知游戏"};
            const QStringList keys{"client","web","game"};
            for(int i=0;i<3;++i) {
                Object r=data[keys[i]].toObject();
                int total=r["total"].toInt(), inside=r["inside"].toInt();
                int sockets=r["connected"].toInt(), hits=r["confirmed"].toInt();
                if(i<2) { outside |= total>inside; open |= total>0; }
                auto fraction=[](int a,int b){return QString("%1 / %2").arg(a).arg(b);};
                QString status=!known?"未知":!total?"未检测到":!ready?"路由未就绪":
                    total>inside?"有进程在外部":!r["confirmed"].isDouble()?"连接未知":
                    hits?"已确认走 UU":r["changed"].toInt()?"等待重连":sockets?"未命中 UU":"暂无外部连接";
                put(uuTable,i,{titles[i],total?fraction(inside,total):"—",
                               sockets?fraction(hits,sockets):"—",status});
            }
            uuState->setText(!known?"检查失败":ready?"路由已就绪":data["installed"].toBool()?"等待加速":"未检测到 UU");
            uuNote->setText(!ready?"请在 UU 电脑版选择游戏并启用路由模式，再从这里启动 Steam。":
                outside?"普通网络仍有 Steam 进程。请先在 Steam 菜单中退出，再从这里启动。":
                "连接数按源地址和当前路由核对。请在 UU 选择对应游戏，切换目标后重新检查。");
            uuStart->setEnabled(ready && !open);
            uuProbe->setEnabled(ready);
            stamp->setText("检查于 "+QTime::currentTime().toString("HH:mm:ss"));
            notice->setText("按需检查，不在后台扫描游戏");
        });
    }

    void games() {
        auto *v=page();
        auto *box=card(v);
        auto *header=row(box);
        header->addWidget(label("UU 加速","section")); header->addWidget(uuState);
        header->addStretch();
        header->addWidget(button("检查接管",[this]{checkUU();}));
        uuStart=button("启动 UU 版 Steam",[this]{run({"uu","steam"},"启动 Steam",gameLog);},"primary");
        uuStart->setEnabled(false);
        header->addWidget(uuStart);
        uuTable=table(box,{"应用","网络内 / 总进程","经 UU / 总连接","当前状态"});
        uuTable->setFixedHeight(132);
        box->addWidget(uuNote);
        auto *verify=card(v);
        auto *actions=row(verify);
        actions->addWidget(label("进程分流","section")); actions->addStretch();
        actions->addWidget(button("查看名单",[this]{run({"process"},"读取进程名单",gameLog);}));
        actions->addWidget(button("离线实测",[this]{run({"process","--test"},"进程实测",gameLog);}));
        uuProbe=button("联网测 Steam",[this]{run({"uu","probe"},"验证 Steam 商店",gameLog);});
        uuProbe->setEnabled(false); actions->addWidget(uuProbe);
        verify->addWidget(label("离线实测只使用回环端口。联网测试只访问 Steam 商店，不代表游戏对局延迟。","muted",true));
        auto *results=card(v,"检查结果");
        gameLog->setReadOnly(true);
        gameLog->setMinimumHeight(120);
        gameLog->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Ignored);
        gameLog->setPlaceholderText("选择上方的实测项目。检查不会关闭正在运行的游戏或 Steam。");
        results->addWidget(gameLog,1);
        v->setStretch(2,1);
    }

    void tools() {
        auto *v=page();
        auto *main=card(v,"检查与导出");
        auto *checks=row(main);
        checks->addWidget(button("离线检查",[this]{run({"check"},"离线检查",history);}));
        checks->addWidget(button("联网测试 10809",[this]{run({"probe"},"连通性测试",history);}));
        checks->addWidget(button("导出主入口 PAC",[this]{run({"pac","--existing"},"导出主入口 PAC",history);}));
        checks->addStretch();
        auto *independent=card(v);
        auto *line=row(independent);
        line->addWidget(label("独立入口  ·  17890","section")); line->addStretch();
        start=button("启动",[this]{run({"start"},"启动独立入口");});
        stop=button("停止",[this]{
            if (confirm("停止独立入口","使用 17890 的应用会断开，主入口不受影响。","停止"))
                run({"stop"},"停止独立入口");
        });
        start->setEnabled(false); stop->setEnabled(false);
        line->addWidget(start); line->addWidget(stop);
        line->addWidget(button("导出独立 PAC",[this]{run({"pac"},"导出独立 PAC",history);}));
        independent->addWidget(label("主入口已分流时无需另开。关闭面板不会停止已启动的入口。","muted",true));
        auto *rescue=card(v);
        auto *action=row(rescue);
        action->addWidget(label("主入口恢复","section")); action->addStretch();
        resumeButton=button("重新启用分流…",[this]{
            if (confirm("重新启用分流","将先在临时端口检查上次验收的规则和网络。检查通过后切换 10809，失败时保留回滚保护。","重新启用"))
                run({"resume"},"重新启用分流",history);
        },"primary");
        resumeButton->setEnabled(false);
        action->addWidget(resumeButton);
        recover=button("恢复 10809…",[this]{
            if (confirm("恢复主入口","将 10809 恢复到本次切换前的配置？使用主入口的应用可能需要重新连接。独立入口不受影响。","确认恢复"))
                run({"rollback"},"恢复主入口",history);
        },"danger");
        recover->setEnabled(false);
        action->addWidget(recover);
        rescue->addWidget(label("恢复原配置会短暂断开连接。回滚后先停止独立入口，网络稳定后可重新启用分流。","muted",true));
        auto *results=card(v,"操作结果");
        history->setReadOnly(true); history->setMinimumHeight(58);
        history->setPlaceholderText("检查、导出或恢复的结果会显示在这里。");
        results->addWidget(history);
        v->setStretch(3,1);
    }

    void display(const Object &data) {
        auto p=data["primary"].toObject(), s=data["secondary"].toObject();
        auto stage=p["stage"].toString();
        const bool ok=p["ready"].toBool(), guarded=p["guarded"].toBool(), aux=s["ready"].toBool();
        control=data["controller"].toBool();
        mainState->setText(p.isEmpty()?"状态未知":!ok?"未就绪":stage=="restored"?"已回滚":stage=="active"?"分流已启用":"已就绪");
        memory->setText(p["memory_mib"].isDouble()?QString("内存  %1 MiB").arg(p["memory_mib"].toDouble(),0,'f',1):"内存  —");
        guardState->setText(!p["guarded"].isBool()?"状态未知":guarded?"保护中":"未启用");
        const bool verified = p["chat"].isBool() && p["api"].isBool();
        const bool healthy = p["chat"].toBool() && p["api"].toBool();
        guardDetail->setText(verified ? (healthy ? "最近检测通过" : p["chat"].toBool() ? "API 异常" :
                                          p["api"].toBool() ? "ChatGPT 异常" : "最近检测异常") :
                             guarded?"等待连通验证":"未确认连通状态");
        const bool dark=palette().color(QPalette::Window).lightness()<128;
        const QString good=dark?"color:#51DEBB;":"color:#00836C;";
        const QString warn=dark?"color:#F4BD6D;":"color:#AA5305;";
        mainState->setStyleSheet(ok?good:warn);
        guardState->setStyleSheet(guarded && (!verified || healthy)?good:warn);
        auxState->setStyleSheet(aux?good:"");
        auxState->setText(!s["ready"].isBool()?"状态未知":aux?"已就绪":"未运行");
        auxDetail->setText(aux?"独立运行":"可在工具页启动");
        stop->setEnabled(aux);
        recover->setEnabled(stage=="active");
        resumeButton->setEnabled(ok && stage=="restored" && s["ready"].isBool() && !aux);
        start->setEnabled(s["ready"].isBool() && !aux);
        testAll->setEnabled(control);
        rules->setText(data["rules"].isDouble()?QString("%1 条规则").arg(data["rules"].toInt()):"");
        double in=data["download"].toDouble(-1), out=data["upload"].toDouble(-1);
        double dt=sample.isValid()?sample.elapsed()/1000.:0;
        if (!control || lastIn<0 || lastOut<0 || dt<=0 || dt>10 || in<lastIn || out<lastOut) {
            down->setText("↓  下载  —"); up->setText("↑  上传  —"); chart->clear();
        } else {
            auto rx=(in-lastIn)/dt, tx=(out-lastOut)/dt;
            down->setText("↓  下载  "+bytes(rx)+"/s"); up->setText("↑  上传  "+bytes(tx)+"/s");
            chart->add(rx,tx);
        }
        lastIn=control?in:-1; lastOut=control?out:-1; sample.start();
        total->setText(control?"主入口累计    下载  "+bytes(in)+"      上传  "+bytes(out):"主入口统计暂不可用");
        auto rows=data["hits"].toArray();
        hitCount->setText(control?QString("%1 个连接").arg(data["connections"].toInt()):"无法读取连接");
        hits->setRowCount(rows.size());
        for (int i=0;i<rows.size();++i) {
            auto h=rows[i].toObject();
            auto app=h["process"].toString();
            static const QRegularExpression safe("^[一-龥]{1,14}$");
            if (!safe.match(app).hasMatch() && app!="Steam") app="其他";
            put(hits,i,{app,category(h["rule"].toString()),route(h["target"].toString()),QString::number(h["count"].toInt())});
        }
        const auto list=data["nodes"].toArray();
        nodes->setRowCount(list.size());
        for (int i=0;i<list.size();++i) {
            auto n=list[i].toObject();
            QString id=n["id"].toString(), type=n["type"].toString().toLower(), ip=n["ip"].toString();
            auto latency=n["delay"].toInt();
            put(nodes,i,{route(id),type=="hysteria2"?"Hysteria2":type=="vless"?"VLESS":"—",
                         ip=="IPv4"||ip=="IPv6"?ip:"—", !n["alive"].isBool()?"待测":n["alive"].toBool()?"可用":"未连通",
                         latency>0?QString("%1 毫秒").arg(latency):"—"});
            auto *b=nodes->cellWidget(i,5);
            if (!b || b->property("node").toString()!=id) {
                b=button("测速",[this,id]{ run({"speed",id},route(id)+" 测速"); },"link");
                b->setProperty("node",id);
                nodes->setCellWidget(i,5,b);
            }
            b->setEnabled(control && route(id).startsWith("节点"));
        }
        QSet<QString> updated;
        const auto lines=data["groups"].toArray();
        for (auto val: lines) {
            auto info=val.toObject();
            auto id=info["id"].toString();
            if (!groups.contains(id) || !control) continue;
            updated.insert(id);
            auto &g=groups[id];
            QString now=info["now"].toString();
            QStringList options, old;
            const auto opts=info["options"].toArray();
            for (auto key:opts) if (key=="auto" || route(key.toString()).startsWith("节点")) options << key.toString();
            auto *pick=g.options;
            for(int i=0;i<pick->count();++i) old << pick->itemData(i).toString();
            if (old!=options || g.current!=now) {
                g.current=now;
                pick->clear();
                for(auto key:options) pick->addItem(route(key),key);
                pick->setCurrentIndex(pick->findData(now));
            }
            pick->setEnabled(!options.isEmpty());
            g.apply->setEnabled(pick->currentIndex()>=0 && pick->currentData().toString()!=now);
            g.active->setText("当前  ·  "+route(info["active"].toString()));
        }
        for(auto i=groups.begin();i!=groups.end();++i) {
            if (updated.contains(i.key())) continue;
            i->options->clear();
            i->options->setEnabled(false); i->apply->setEnabled(false); i->active->setText("暂不可用");
        }
    }

    void invoke(QStringList args, int timeout, Callback callback) {
        auto *job=new QProcess(this);
        job->setStandardErrorFile(QProcess::nullDevice());
        job->setStandardInputFile(QProcess::nullDevice());
        bool diagnostic=args.value(0)=="uu" || args.value(0)=="process" || args.value(0)=="resume";
        auto finish=[job,callback,diagnostic](bool success) {
            if (job->property("done").toBool()) return;
            job->setProperty("done",true);
            job->deleteLater();
            callback(success, (success||diagnostic)?job->readAllStandardOutput():QByteArray{});
        };
        connect(job,&QProcess::finished,this,[finish](int code,QProcess::ExitStatus state) {
            finish(code==0 && state==QProcess::NormalExit);
        });
        connect(job,&QProcess::errorOccurred,this,[finish](QProcess::ProcessError e) {
            if (e==QProcess::FailedToStart) finish(false);
        });
        QTimer::singleShot(timeout,job,[job]{if (job->state()!=QProcess::NotRunning) job->kill();});
        job->start("/usr/bin/python3",QStringList{"-I","-B",entry}+args);
    }

    void refresh() {
        if (!isVisible() || isMinimized() || fetching || busy || pages->currentIndex()==3) return;
        fetching=true;
        int seq=revision;
        invoke({"dashboard"},14000,[this,seq](bool ok,const QByteArray &output) {
            fetching=false;
            if (seq!=revision) { refresh(); return; }
            auto data=QJsonDocument::fromJson(output).object();
            display(data);
            stamp->setText(ok && !data.isEmpty()?"更新于 "+QTime::currentTime().toString("HH:mm:ss"):"状态读取失败");
        });
    }

    void run(QStringList args,QString action,QPlainTextEdit *result=nullptr) {
        if (busy) return;
        busy=true; ++revision;
        pages->setEnabled(false);
        notice->setText("正在"+action+"…");
        if (result) result->setPlainText(notice->text());
        invoke(args,args.value(0)=="resume"?135000:95000,[this,action,result](bool ok,const QByteArray &output) {
            busy=false;
            pages->setEnabled(true);
            QString msg=action+(ok?"完成":"失败，请检查状态后重试。");
            QString value=QString::fromUtf8(output).trimmed().left(4000);
            if(result) result->setPlainText(value.isEmpty()?msg:value);
            if (!result && action.endsWith("测速") && !value.isEmpty()) msg=value.left(120).replace('\n',' ');
            notice->setText(msg);
            if (result==gameLog && action=="启动 Steam") checkUU();
            else refresh();
        });
    }

    void theme() {
        bool dark=palette().color(QPalette::Window).lightness()<128;
        setStyleSheet(QString(R"(
            QWidget#window, QWidget#surface, QScrollArea {background:%1;}
            QWidget#bar, QFrame#card, QTableWidget, QHeaderView, QPlainTextEdit, QComboBox, QLineEdit {background:%2;}
            QWidget {color:%3;}
            QFrame#card {border:1px solid %4; border-radius:14px;}
            QWidget#bar {border-bottom:1px solid %4;}
            QLabel#brand {font-size:19px; font-weight:700;}
            QLabel#section {font-size:16px; font-weight:600;}
            QLabel#strong {font-weight:600;}
            QLabel#metric {font-size:22px;font-weight:650;}
            QLabel#muted {color:%5;font-size:13px;}
            QLabel#download {color:%6; font-weight:600;}
            QLabel#upload {color:%7; font-weight:600;}
            QHeaderView::section {background:%1; border:0; color:%5; padding:5px; font-size:13px;}
            QLineEdit, QPlainTextEdit, QComboBox {padding:7px 9px; border:1px solid %4;border-radius:7px;}
            QComboBox::drop-down {border:0; width:24px;} QComboBox::down-arrow {image:none;}
            QLineEdit:focus,QComboBox:focus,QPushButton:focus {border:1px solid %6;}
            QPushButton {border:1px solid %4; border-radius:7px; padding:6px 13px; background:%2;}
            QPushButton:hover, QPushButton#nav:hover, QPushButton#link:hover {background:%1;border-color:%6;}
            QPushButton#primary {background:#255ED1; color:white; border:1px solid #255ED1;}
            QPushButton#primary:hover {background:#174CBA;}
            QPushButton#nav {color:%5;border:1px solid transparent;padding:8px 12px;}
            QPushButton#nav:checked {background:%8; color:%6; font-weight:600;}
            QPushButton#link {color:%6; border:0;}
            QPushButton#danger {color:%9; border:1px solid %9;}
            QPushButton:disabled, QPushButton#primary:disabled, QPushButton#link:disabled {color:%5;background:%1;border-color:%4;}
        )").arg(dark?"#15191F":"#F3F6FA",dark?"#21262E":"#FFFFFF",dark?"#E8EDF6":"#172538",
                dark?"#39414E":"#DDE5EE",dark?"#A9B4C5":"#607189",dark?"#91BCFF":"#245FC9",
                dark?"#55D8BC":"#00826F",dark?"#283C5B":"#E8F0FF",dark?"#FF949C":"#BF3442"));
    }
protected:
    void changeEvent(QEvent *e) override {
        QWidget::changeEvent(e);
        if (e->type()==QEvent::WindowStateChange && !isMinimized()) refresh();
    }
    void closeEvent(QCloseEvent *e) override {
        if (busy) { e->ignore(); notice->setText("操作正在进行，请在完成后关闭窗口。"); }
        else QWidget::closeEvent(e);
    }
    void showEvent(QShowEvent *e) override { QWidget::showEvent(e); QTimer::singleShot(0,this,[this]{ refresh(); }); }
public:
    explicit Window(QString script) : entry(script) {
        setWindowTitle("LocalProxy");
        setObjectName("window");
        auto icon=QIcon(QFileInfo(entry).dir().filePath("localproxy.svg"));
        setWindowIcon(icon);
        auto *layout=new QVBoxLayout(this);
        layout->setContentsMargins(0,0,0,0); layout->setSpacing(0);
        auto *bar=new QWidget; bar->setObjectName("bar"); layout->addWidget(bar);
        auto *header=new QHBoxLayout(bar);
        header->setContentsMargins(22,13,22,13); header->setSpacing(6);
        auto *logo=label(""); logo->setPixmap(icon.pixmap(33,33)); header->addWidget(logo);
        header->addWidget(label("LocalProxy","brand")); header->addStretch();
        auto *nav=new QButtonGroup(this);
        for (const QString name:{"概览","节点与线路","分流查询","进程与 UU","工具与恢复"}) {
            auto *b=button(name,[]{ },"nav");
            b->setCheckable(true);
            header->addWidget(b); nav->addButton(b,nav->buttons().size());
        }
        nav->button(0)->setChecked(true);
        connect(nav,&QButtonGroup::idClicked,pages,&QStackedWidget::setCurrentIndex);
        layout->addWidget(pages,1);
        overview(); routes(); policy(); games(); tools();
        connect(pages,&QStackedWidget::currentChanged,this,[this,nav](int i){
            if(auto *b=nav->button(i)) b->setChecked(true);
            if(i==3) checkUU();
            else {notice->setText("仅统计使用主入口的连接"); refresh();}
        });
        auto *bottom=new QHBoxLayout;
        bottom->setContentsMargins(24,0,22,11); bottom->setSpacing(12);
        notice->setText("仅统计使用主入口的连接");
        bottom->addWidget(notice,1); bottom->addWidget(stamp);
        bottom->addWidget(button("刷新",[this]{if(pages->currentIndex()==3) checkUU(); else refresh();}));
        layout->addLayout(bottom);
        theme();
        auto available=screen()->availableGeometry().size();
        resize(QSize(930,706).boundedTo(available-QSize(24,60)));
        auto *timer=new QTimer(this);
        connect(timer,&QTimer::timeout,this,[this]{refresh();});
        timer->start(2500);
    }
};

int main(int argc, char **argv) {
    QApplication app(argc,argv);
    app.setApplicationName("LocalProxy");
    app.setDesktopFileName("localproxy-linux");
    if(argc!=2 || !QFileInfo(argv[1]).isAbsolute()) return 2;
    Window panel(QString::fromLocal8Bit(argv[1]));
    panel.show();
    return app.exec();
}
