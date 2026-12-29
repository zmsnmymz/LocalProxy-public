// g++ -fPIC -std=c++17 desktop_smoke.cpp -o /tmp/lp-ui-test $(pkg-config --cflags --libs Qt6Widgets)
// QT_QPA_PLATFORM=offscreen /tmp/lp-ui-test
#define main desktop_main
#include "../desktop.cpp"
#undef main
#include <cassert>

// Only a temporary, synthetic command handler is passed to the panel.
int main(int argc, char **argv) {
    QApplication app(argc,argv);
    QTemporaryDir dir;
    assert(dir.isValid());
    QFile mock(dir.filePath("localproxy.py"));
    if (!mock.open(QIODevice::WriteOnly)) return 1;
    mock.write(R"py(
import sys, json, os
assert sys.flags.isolated and sys.dont_write_bytecode
if sys.argv[1:] == ['dashboard'] and os.path.exists(__file__ + ".restored"):
    print(json.dumps(dict(controller=False, rules=1, primary=dict(
        ready=True, guarded=False, stage="restored"), secondary=dict(ready=False))))
elif sys.argv[1:] == ['dashboard']:
    print(json.dumps(dict(
        controller=True, rules=239, connections=1, upload=7, download=12,
        primary=dict(ready=True,guarded=True,stage="active",chat=True,api=False),
        secondary=dict(ready=False),
        nodes=[dict(id='N1',type='Hysteria2',ip='IPv4',delay=87,alive=True)],
        groups=[dict(id='LP-AI',now='auto',active='N1',options=['auto','N1'])],
        hits=[dict(rule='InName',process='Steam',target='LP-DOWNLOAD',count=1)])))
elif sys.argv[1:] == ['explain','example.org','--process','steam']:
    print('进程查询完成')
elif sys.argv[1:] == ['uu','status','--json']:
    print(json.dumps(dict(installed=True, ready=True,
        client=dict(total=2, inside=2, connected=4, confirmed=2),
        web=dict(total=7, inside=7, connected=0, confirmed=0),
        game=dict(total=2, inside=2, connected=3, confirmed=1))))
elif sys.argv[1:] == ['process','--test']:
    print('自检已完成')
elif sys.argv[1:] == ['uu','probe']:
    print('未确认 UU 路由')
    sys.exit(1)
else:
    raise AssertionError(sys.argv[1:])
)py");
    mock.close();

    Window w(mock.fileName());
    w.show();
    auto *pages=w.findChild<QStackedWidget *>();
    assert(pages && pages->count()==5);
    auto wait=[&](auto condition) {
        QElapsedTimer timer;
        timer.start();
        while(!condition() && timer.elapsed()<4000) {
            app.processEvents(QEventLoop::AllEvents,20);
            QThread::msleep(5);
        }
        assert(condition());
    };
    auto has=[&](QString text) {
        for(auto *l:w.findChildren<QLabel *>()) if(l->text()==text) return true;
        return false;
    };
    wait([&]{return has("API 异常");});
    assert(has("保护中") && !has("最近检测通过"));
    auto *hits=pages->widget(0)->findChild<QTableWidget *>();
    assert(hits->rowCount()==1 && hits->item(0,0)->text()=="Steam");
    assert(hits->item(0,1)->text()=="入口" && hits->item(0,2)->text()=="下载");
    pages->setCurrentIndex(1);
    auto *nodes=pages->widget(1)->findChild<QTableWidget *>();
    assert(nodes->rowCount()==1 && nodes->item(0,4)->text()=="87 毫秒");
    pages->setCurrentIndex(2);
    auto fields=pages->widget(2)->findChildren<QLineEdit*>();
    assert(fields.size()==2);
    fields[0]->setText("example.org");
    fields[1]->setText("steam");
    auto *result=pages->widget(2)->findChild<QPlainTextEdit *>();
    fields[0]->returnPressed();
    wait([&]{return result->toPlainText()=="进程查询完成";});
    fields[0]->setText("https://example.org/");
    fields[0]->returnPressed();
    assert(result->toPlainText().startsWith("请填写"));
    wait([&]{return w.findChildren<QProcess *>().isEmpty();});
    auto findButton=[&](QString name) -> QPushButton * {
        for(auto *b:w.findChildren<QPushButton *>()) if(b->text()==name) return b;
        return nullptr;
    };
    assert(!findButton("重新启用分流…")->isEnabled());
    assert(findButton("恢复 10809…")->isEnabled());
    auto *gamePage=findButton("进程与 UU");
    assert(gamePage); gamePage->click();
    wait([&]{return has("路由已就绪") && pages->isEnabled();});
    assert(gamePage->isChecked() && pages->currentIndex()==3);
    auto *uu=pages->widget(3)->findChild<QTableWidget *>();
    assert(uu && uu->rowCount()==3 && uu->item(2,1)->text()=="2 / 2");
    assert(uu->item(2,2)->text()=="1 / 3" && uu->item(2,3)->text()=="已确认走 UU");
    assert(!findButton("启动 UU 版 Steam")->isEnabled());
    auto *gameLog=pages->widget(3)->findChild<QPlainTextEdit *>();
    findButton("离线实测")->click();
    wait([&]{return gameLog->toPlainText()=="自检已完成";});
    findButton("联网测 Steam")->click();
    wait([&]{return gameLog->toPlainText()=="未确认 UU 路由";});
    QFile restored(mock.fileName()+".restored");
    assert(restored.open(QIODevice::WriteOnly)); restored.close();
    findButton("工具与恢复")->click();
    wait([&]{return has("已回滚") && w.findChildren<QProcess *>().isEmpty();});
    assert(pages->currentIndex()==4);
    assert(findButton("重新启用分流…")->isEnabled());
    assert(!findButton("恢复 10809…")->isEnabled());
    w.close();
}
