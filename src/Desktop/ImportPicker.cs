using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace DshProxy.Desktop;

internal sealed class ImportPicker : Window
{
    const int MaxSelectable = 32;

    static readonly Brush BackBrush = Paint("#F3F6FA");
    static readonly Brush PanelBrush = Paint("#FFFFFF");
    static readonly Brush InkBrush = Paint("#16263A");
    static readonly Brush NoteBrush = Paint("#526578");
    static readonly Brush LineBrush = Paint("#DAE3EC");
    static readonly Brush AccentBrush = Paint("#087763");
    static readonly Brush OkBrush = Paint("#086854");
    static readonly Brush WarnBrush = Paint("#915500");

    readonly List<(int Index, string Display, string Code, bool Dedicated)> items =
        new List<(int Index, string Display, string Code, bool Dedicated)>();
    readonly List<(CheckBox Box, int Index, bool Allowed)> boxes =
        new List<(CheckBox Box, int Index, bool Allowed)>();

    readonly Button confirmButton;
    readonly Button selectButton;
    readonly TextBlock countText;
    readonly TextBlock noticeText;

    internal int[] Selected { get; private set; } = Array.Empty<int>();

    internal ImportPicker(IReadOnlyList<(int Index, string Display, string Code, bool Dedicated)> rows,Func<int,bool>? bind=null)
    {
        var source = rows ?? Array.Empty<(int Index, string Display, string Code, bool Dedicated)>();
        foreach (var row in source)
            items.Add((row.Index, row.Display ?? "", row.Code ?? "", row.Dedicated));

        Title = "选择要导入的本机节点";
        double workHeight = Math.Max(300, SystemParameters.WorkArea.Height - 60);
        double workWidth = Math.Max(360, SystemParameters.WorkArea.Width - 40);
        double height = Math.Min(640, workHeight);
        Width = Math.Min(580, workWidth);
        Height = height;
        MinWidth = Math.Min(420, Width);
        MinHeight = Math.Min(360, height);
        MaxHeight = Math.Max(MinHeight, Math.Min(760, SystemParameters.WorkArea.Height - 20));
        ResizeMode = ResizeMode.CanResize;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ShowInTaskbar = false;
        FontFamily = new FontFamily("Microsoft YaHei UI");
        FontSize = 14;
        UseLayoutRounding = true;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);
        Background = BackBrush;
        Foreground = InkBrush;

        var root = new Grid { Background = BackBrush };
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var body = new StackPanel();
        var card = new Border
        {
            Background = PanelBrush,
            BorderBrush = LineBrush,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(22, 18, 22, 18),
            Margin = new Thickness(20, 16, 20, 14),
            Child = body
        };
        var scroll = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Focusable = false,
            CanContentScroll = false,
            Content = card
        };
        Grid.SetRow(scroll, 0);
        root.Children.Add(scroll);

        body.Children.Add(new TextBlock
        {
            Text = "本地导入映射",
            FontSize = 19,
            FontWeight = FontWeights.DemiBold,
            Foreground = InkBrush,
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Top
        });
        body.Children.Add(new TextBlock
        {
            Text = "请核对以下条目、所属组和原因。仅标注为可导入的条目可以勾选，默认不选，最多可选择 32 条。",
            Foreground = NoteBrush,
            FontSize = 13,
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 21,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 4, 0, 4)
        });
        body.Children.Add(new TextBlock
        {
            Text = "保存到本机 · 仅导入选中条目 · 不会自动连接。",
            Foreground = OkBrush,
            FontSize = 13,
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 21,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 0, 0, 10)
        });

        if (items.Count == 0)
        {
            body.Children.Add(new TextBlock
            {
                Text = "没有可显示的导入条目。",
                Foreground = NoteBrush,
                FontSize = 13,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 4, 0, 4)
            });
        }

        foreach (var item in items)
        {
            bool pending=item.Code=="confirm"&&bind!=null;
            bool allowed = item.Code == "ok"||pending;
            string reason = Reason(item.Code);
            string group = item.Dedicated ? "AI 专用组" : "通用组";
            string display = item.Display.Length > 0 ? item.Display : "（未命名条目）";

            var box = new CheckBox
            {
                IsChecked = false,
                IsEnabled = allowed,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 2, 10, 0),
                Foreground = InkBrush,
                Cursor = allowed ? Cursors.Hand : Cursors.Arrow
            };
            AutomationProperties.SetName(box, "选择 " + display);
            box.ToolTip = allowed ? "勾选后导入此条。" : "此条不可导入：" + reason;
            box.Checked += (_, _) =>
            {
                if (!allowed)
                {
                    box.IsChecked = false;
                    ShowNotice("此条不可导入，无法勾选：" + reason);
                    UpdateSelection();
                    return;
                }
                if (SelectedCount() > MaxSelectable)
                {
                    box.IsChecked = false;
                    ShowNotice("最多只能选择 " + MaxSelectable + " 条，请先取消其他已选条目。");
                    UpdateSelection();
                    return;
                }
                if(pending){
                    if(!bind!(item.Index)){box.IsChecked=false;ShowNotice("未确认，原条目继续停用。");return;}
                    pending=false;
                    box.ToolTip="已确认新的严格验证候选，仍需验证线路。";
                }
                ClearNotice();
                UpdateSelection();
            };
            box.Unchecked += (_, _) => UpdateSelection();

            var detail = new StackPanel();
            detail.Children.Add(new TextBlock
            {
                Text = display,
                Foreground = InkBrush,
                FontSize = 14,
                FontWeight = FontWeights.DemiBold,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Top
            });
            detail.Children.Add(new TextBlock
            {
                Text = group + " · " + reason,
                Foreground = allowed ? OkBrush : WarnBrush,
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap,
                LineHeight = 18,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 2, 0, 0)
            });

            var line = new Grid();
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            line.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            Grid.SetColumn(box, 0);
            Grid.SetColumn(detail, 1);
            line.Children.Add(box);
            line.Children.Add(detail);

            var rowBorder = new Border
            {
                BorderBrush = LineBrush,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(0, 9, 0, 9),
                Child = line
            };
            body.Children.Add(rowBorder);

            boxes.Add((box, item.Index, allowed));
        }

        var footer = new Border
        {
            Background = BackBrush,
            BorderBrush = LineBrush,
            BorderThickness = new Thickness(0, 1, 0, 0),
            Padding = new Thickness(20, 12, 20, 14)
        };
        var foot = new StackPanel();

        countText = new TextBlock
        {
            Foreground = NoteBrush,
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 18,
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 0, 0, 4)
        };
        foot.Children.Add(countText);

        noticeText = new TextBlock
        {
            Foreground = WarnBrush,
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 18,
            VerticalAlignment = VerticalAlignment.Top,
            Visibility = Visibility.Collapsed,
            Margin = new Thickness(0, 0, 0, 4)
        };
        foot.Children.Add(noticeText);

        var actions = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right };

        selectButton = MakeButton("选中合法条目", false);
        selectButton.Name = "SelectValid";
        AutomationProperties.SetName(selectButton, "选中合法条目");
        selectButton.Margin = new Thickness(8, 4, 0, 0);
        selectButton.Click += (_, _) =>
        {
            int validCount = boxes.Count(entry => entry.Allowed&&(entry.Box.IsChecked==true||items.All(x=>x.Index!=entry.Index||x.Code!="confirm")));
            int taken = SelectedCount();
            foreach (var entry in boxes)
            {
                if (!entry.Allowed||items.Any(x=>x.Index==entry.Index&&x.Code=="confirm")) continue;
                if (entry.Box.IsChecked == true) continue;
                if (taken >= MaxSelectable) break;
                entry.Box.IsChecked = true;
                taken++;
            }
            if (validCount > MaxSelectable)
                ShowNotice("可导入条目超过 " + MaxSelectable + " 条，最多只能选择 " + MaxSelectable + " 条，已选中前 " + MaxSelectable + " 条。");
            else
                ClearNotice();
            UpdateSelection();
        };
        actions.Children.Add(selectButton);

        var clearButton = MakeButton("全部取消", false);
        clearButton.Name = "ClearSelection";
        AutomationProperties.SetName(clearButton, "全部取消");
        clearButton.Margin = new Thickness(8, 4, 0, 0);
        clearButton.Click += (_, _) =>
        {
            foreach (var entry in boxes)
                if (entry.Box.IsChecked == true) entry.Box.IsChecked = false;
            ClearNotice();
            UpdateSelection();
        };
        actions.Children.Add(clearButton);

        confirmButton = MakeButton("确认", true);
        confirmButton.Name = "ConfirmImport";
        confirmButton.IsDefault = true;
        AutomationProperties.SetName(confirmButton, "确认");
        confirmButton.Margin = new Thickness(8, 4, 0, 0);
        confirmButton.Click += (_, _) => Confirm();
        actions.Children.Add(confirmButton);

        var cancel = MakeButton("取消", false);
        cancel.Name = "CancelImport";
        cancel.IsCancel = true;
        AutomationProperties.SetName(cancel, "取消");
        cancel.Margin = new Thickness(8, 4, 0, 0);
        cancel.Click += (_, _) => Finish(false);
        actions.Children.Add(cancel);

        foot.Children.Add(actions);
        footer.Child = foot;
        Grid.SetRow(footer, 1);
        root.Children.Add(footer);
        Content = root;

        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) { Finish(false); e.Handled = true; }
        };

        UpdateSelection();
    }

    static Brush Paint(string hex)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        brush.Freeze();
        return brush;
    }

    static string Reason(string code) => code switch
    {
        "ok" => "可导入",
        "confirm" => "来源跳过校验。勾选以单独核对可信指纹并生成新候选",
        "profile" => "带宽或窗口超出范围、单位不明确，请更正后重试",
        "trust" => "缺少证书名称或证书要求无法确认",
        "type" => "条目类型不受支持",
        "duplicate" => "名称、相同线路档位或字段重复，请核对",
        "name" => "名称无效或重复",
        "limit" => "超出数量上限",
        "missing" => "缺少必要字段",
        "invalid" => "内容无效",
        "overflow" => "超出长度或容量上限",
        "password" => "认证密码缺失或不可用",
        "syntax" => "文件格式不受支持或存在歧义",
        "unsupported" => "含未支持的协议或字段，整条保留在源文件中。核实后再手填支持项",
        _ => "需处理"
    };

    static Button MakeButton(string text, bool primary) => new Button
    {
        Content = new TextBlock
        {
            Text = text,
            Foreground = primary ? Brushes.White : InkBrush,
            FontWeight = primary ? FontWeights.DemiBold : FontWeights.Normal,
            VerticalAlignment = VerticalAlignment.Center
        },
        MinWidth = 88,
        MinHeight = 36,
        Padding = new Thickness(14, 7, 14, 7),
        Foreground = primary ? Brushes.White : InkBrush,
        Background = primary ? AccentBrush : PanelBrush,
        BorderBrush = primary ? AccentBrush : LineBrush,
        FontWeight = primary ? FontWeights.DemiBold : FontWeights.Normal,
        Cursor = Cursors.Hand
    };

    int SelectedCount() => boxes.Count(entry => entry.Allowed && entry.Box.IsChecked == true);

    void UpdateSelection()
    {
        int count = SelectedCount();
        countText.Text = count == 0
            ? "尚未选中任何条目，至少选中 1 条后才能确认，最多可选择 " + MaxSelectable + " 条。"
            : "已选 " + count + " / " + MaxSelectable + " 条，确认后仅导入选中条目。";
        confirmButton.IsEnabled = count is > 0 and <= MaxSelectable;
        selectButton.IsEnabled = boxes.Any(entry => entry.Allowed);
        foreach (var entry in boxes)
        {
            if (!entry.Allowed)
            {
                entry.Box.IsEnabled = false;
                continue;
            }
            bool isChecked = entry.Box.IsChecked == true;
            entry.Box.IsEnabled = isChecked || count < MaxSelectable;
            entry.Box.Cursor = entry.Box.IsEnabled ? Cursors.Hand : Cursors.Arrow;
        }
    }

    void Confirm()
    {
        int invalidChecked = boxes.Count(entry => !entry.Allowed && entry.Box.IsChecked == true);
        if (invalidChecked > 0)
        {
            foreach (var entry in boxes)
                if (!entry.Allowed && entry.Box.IsChecked == true) entry.Box.IsChecked = false;
            ShowNotice("存在不可导入的条目，已取消勾选，请核对后再确认。");
            UpdateSelection();
            return;
        }
        int[] picked = boxes
            .Where(entry => entry.Allowed && entry.Box.IsChecked == true)
            .Select(entry => entry.Index)
            .ToArray();
        if (picked.Length == 0)
        {
            ShowNotice("请至少选中 1 条可导入的条目后再确认。");
            UpdateSelection();
            return;
        }
        if (picked.Length > MaxSelectable)
        {
            ShowNotice("最多只能选择 " + MaxSelectable + " 条，请取消多余条目后再确认。");
            UpdateSelection();
            return;
        }
        Selected = picked;
        Finish(true);
    }

    void ShowNotice(string message)
    {
        noticeText.Text = message;
        noticeText.Visibility = Visibility.Visible;
    }

    void ClearNotice()
    {
        noticeText.Text = "";
        noticeText.Visibility = Visibility.Collapsed;
    }

    void Finish(bool confirmed)
    {
        if (!confirmed) Selected = Array.Empty<int>();
        try { DialogResult = confirmed; }
        catch (InvalidOperationException) { Close(); }
    }
}
