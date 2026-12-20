using System;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using DshProxy.Core;

namespace DshProxy.Desktop;

internal sealed class NodeEditor : System.Windows.Window
{
    readonly TextBox nameBox, serverBox, portBox, sniBox;
    readonly PasswordBox authBox, obfsBox, pinBox;
    readonly TextBox[] profileFields=new TextBox[6];
    readonly PersonalNode? previous;
    bool trustEdited;
    readonly CheckBox pinConsent=new(){Name="ConfirmPin",Content="已从可信来源核对该端点与证书指纹的对应关系"};
    readonly TextBlock errorText;
    readonly Brush inkBrush, noteBrush, lineBrush, fieldBrush, panelBrush;
    readonly Brush backBrush, accentBrush, accentTextBrush;

    public PersonalNode? Result { get; private set; }

    readonly CheckBox save=new(){Name="Remember",Content="保存在这台电脑（不勾选则仅本次使用）"};
    readonly CheckBox ai=new(){Name="Dedicated",Content="仅供 AI 专用组使用"};
    public bool Remember=>save.IsChecked==true;
    public bool Dedicated=>ai.IsChecked==true;
    public NodeEditor(PersonalNode? original, bool dark,bool remember=false,bool dedicated=false)
    {
        previous=original;
        Title = original is null ? "添加节点" : "编辑节点";
        double workHeight = Math.Max(300, SystemParameters.WorkArea.Height - 60);
        double workWidth = Math.Max(360, SystemParameters.WorkArea.Width - 40);
        double height = Math.Min(750, workHeight);
        Width = Math.Min(560, workWidth);
        Height = height;
        MinWidth = Math.Min(420, Width);
        MinHeight = Math.Min(340, height);
        MaxHeight = Math.Max(MinHeight, Math.Min(760, SystemParameters.WorkArea.Height - 20));
        ResizeMode = ResizeMode.CanResize;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ShowInTaskbar = false;
        FontFamily = new FontFamily("Microsoft YaHei UI");
        FontSize = 14;
        UseLayoutRounding = true;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Display);

        static Brush Paint(string hex) => new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        backBrush = Paint(dark ? "#111B27" : "#F3F6FA");
        panelBrush = Paint(dark ? "#192737" : "#FFFFFF");
        inkBrush = Paint(dark ? "#ECF2FA" : "#16263A");
        noteBrush = Paint(dark ? "#ACBED0" : "#526578");
        lineBrush = Paint(dark ? "#304356" : "#DAE3EC");
        fieldBrush = Paint(dark ? "#111B27" : "#F3F6FA");
        accentBrush = Paint(dark ? "#69DDC3" : "#087763");
        accentTextBrush = dark ? Paint("#08221E") : Brushes.White;
        var errorBrush = Paint(dark ? "#FF8C8C" : "#A32323");

        Background = backBrush;
        Foreground = inkBrush;

        var root = new Grid{Background=backBrush};
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var form = new StackPanel();
        var card = new Border
        {
            Background = panelBrush,
            BorderBrush = lineBrush,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(22, 18, 22, 18),
            Margin = new Thickness(20, 18, 20, 14),
            Child = form
        };
        var scroll = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Focusable = false,
            Content = card,
            CanContentScroll = false
        };
        Grid.SetRow(scroll, 0);
        root.Children.Add(scroll);

        form.Children.Add(new TextBlock
        {
            Text = original is null ? "添加个人节点" : "编辑个人节点",
            FontSize = 20,
            FontWeight = FontWeights.DemiBold,
            Foreground = inkBrush,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 4)
        });
        form.Children.Add(new TextBlock
        {
            Text = "协议 Hysteria2 · TLS 严格校验 · 默认仅在本次使用，可选择本机保存。",
            Foreground = noteBrush,
            FontSize = 13,
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 21,
            Margin = new Thickness(0, 0, 0, 8)
        });

        this.save.IsChecked=remember;ai.IsChecked=dedicated;
        foreach(var option in new[]{this.save,ai}){
            option.Foreground=inkBrush;option.Margin=new Thickness(0,3,0,6);form.Children.Add(option);
        }
        nameBox = AddField(form, "节点名称", "名称会显示在节点列表中，请不要填写密码、密钥等秘密信息。",
            Input("NodeName", original?.Name ?? "", 128));
        serverBox = AddField(form, "服务器", "填写节点供应方提供的公网 IP 或域名，不含协议或端口。",
            Input("Server", original?.Server ?? "", 255));
        portBox = AddField(form, "端口", "范围 1–65535，默认 443。",
            Input("Port", original?.Port.ToString() ?? "443", 5));
        portBox.InputScope = new InputScope();
        portBox.InputScope.Names.Add(new InputScopeName(InputScopeNameValue.Number));
        portBox.PreviewTextInput += (_, e) =>
        {
            foreach (char c in e.Text)
                if (c < '0' || c > '9') { e.Handled = true; return; }
        };
        DataObject.AddPastingHandler(portBox, (_, e) =>
        {
            if (!e.DataObject.GetDataPresent(DataFormats.Text)) return;
            foreach (char c in e.DataObject.GetData(DataFormats.Text) as string ?? "")
                if (c < '0' || c > '9') { e.CancelCommand(); return; }
        });

        authBox = AddField(form, "认证密码", "以掩码显示，本机保存时由 Windows 当前用户保护。",
            Secret("Auth", original?.Auth ?? "", 512));
        sniBox = AddField(form, "证书服务器名（SNI）", "请填写服务商给出的证书域名，不含网址前缀或端口。",
            Input("Sni", original?.Sni ?? "", 255));
        obfsBox = AddField(form, "Salamander 混淆密码（可选）", "留空表示不使用 Salamander 混淆。",
            Secret("Obfs", original?.Obfs ?? "", 512));

        pinBox=AddField(form,"服务端证书 SHA-256 指纹（可选）","常规证书请留空。指纹按指定服务端证书匹配，不能填写浏览器指纹。修改地址、端口或证书名会清除指纹，请重新填写并核对。",
            Secret("CertificatePin",original?.Fingerprint??"",96));
        pinConsent.Foreground=inkBrush;form.Children.Add(pinConsent);
        pinBox.PasswordChanged+=(_,_)=>{trustEdited=true;pinConsent.IsChecked=false;};
        foreach(var input in new[]{serverBox,portBox,sniBox})
            input.TextChanged+=(_,_)=>{pinBox.Clear();pinConsent.IsChecked=false;};
        var advanced=new StackPanel();
        var values=(original?.Profile??new()).Values();
        string[] labels=["下载带宽","上传带宽","初始流窗口","最大流窗口","初始连接窗口","最大连接窗口"];
        for(int i=0;i<6;i++)profileFields[i]=AddField(advanced,labels[i],i<2?"整数 Mbps，留空使用默认":"字节，留空使用默认",
            Input("Profile"+i,values[i]?.ToString()??"",12));
        form.Children.Add(new Expander{Header="带宽与接收窗口",Foreground=inkBrush,Content=advanced,Margin=new Thickness(0,10,0,4)});
        errorText = new TextBlock
        {
            Foreground = errorBrush,
            FontSize = 13,
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 21,
            Margin = new Thickness(0, 10, 0, 0),
            Visibility = Visibility.Collapsed
        };
        form.Children.Add(errorText);

        var footer = new Border
        {
            Background = backBrush,
            BorderBrush = lineBrush,
            BorderThickness = new Thickness(0, 1, 0, 0),
            Padding = new Thickness(20, 12, 20, 14)
        };
        var actions = new Grid();
        actions.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        actions.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        actions.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        actions.Children.Add(new TextBlock
        {
            Text = "取消不会保存任何修改。",
            Foreground = noteBrush,
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center
        });

        var cancel = MakeButton("取消", false);
        cancel.IsCancel = true;
        AutomationProperties.SetName(cancel, "取消");
        cancel.Click += (_, _) => Finish(false);
        Grid.SetColumn(cancel, 1);
        actions.Children.Add(cancel);

        var save = MakeButton("保存", true);
        save.Name = "SaveNode";
        save.IsDefault = true;
        AutomationProperties.SetName(save, "保存节点");
        save.Click += Save;
        Grid.SetColumn(save, 2);
        actions.Children.Add(save);

        footer.Child = actions;
        Grid.SetRow(footer, 1);
        root.Children.Add(footer);
        Content = root;

        Loaded += (_, _) =>
        {
            nameBox.Focus();
            nameBox.SelectAll();
        };
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) { Finish(false); e.Handled = true; }
        };
        Closed += (_, _) =>
        {
            authBox.Clear();
            obfsBox.Clear();pinBox.Clear();
        };
    }

    Button MakeButton(string text, bool primary) => new()
    {
        Content = new TextBlock{Text=text,Foreground=primary?accentTextBrush:inkBrush},
        MinWidth = 88,
        MinHeight = 36,
        Padding = new Thickness(16, 8, 16, 8),
        Margin = new Thickness(10, 0, 0, 0),
        Foreground = primary ? accentTextBrush : inkBrush,
        Background = primary ? accentBrush : panelBrush,
        BorderBrush = primary ? accentBrush : lineBrush,
        FontWeight = primary ? FontWeights.DemiBold : FontWeights.Normal,
        Cursor = Cursors.Hand
    };

    TextBox Input(string wpfName, string text, int maxLength) => new()
    {
        Name = wpfName,
        Text = text,
        MaxLength = maxLength,
        MinHeight = 36,
        Padding = new Thickness(10, 7, 10, 7),
        Foreground = inkBrush,
        Background = fieldBrush,
        BorderBrush = lineBrush,
        CaretBrush = inkBrush,
        VerticalContentAlignment = VerticalAlignment.Center
    };

    PasswordBox Secret(string wpfName, string password, int maxLength) => new()
    {
        Name = wpfName,
        Password = password,
        MaxLength = maxLength,
        MinHeight = 36,
        Padding = new Thickness(10, 7, 10, 7),
        Foreground = inkBrush,
        Background = fieldBrush,
        BorderBrush = lineBrush,
        CaretBrush = inkBrush,
        VerticalContentAlignment = VerticalAlignment.Center
    };

    T AddField<T>(Panel form, string label, string hint, T input) where T : Control
    {
        AutomationProperties.SetName(input, label);
        input.ToolTip = hint;
        form.Children.Add(new TextBlock
        {
            Text = label,
            Foreground = inkBrush,
            FontWeight = FontWeights.DemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 7, 0, 3)
        });
        form.Children.Add(input);
        form.Children.Add(new TextBlock
        {
            Text = hint,
            Foreground = noteBrush,
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 18,
            Margin = new Thickness(0, 4, 0, 0)
        });
        return input;
    }

    void Save(object sender, RoutedEventArgs e)
    {
        Result = null;
        errorText.Visibility = Visibility.Collapsed;
        errorText.Text = "";
        try
        {
            Result = PersonalNode.Create(nameBox.Text, serverBox.Text, portBox.Text,
                authBox.Password, sniBox.Text, obfsBox.Password,
                pinBox.Password.Length==0?null:pinBox.Password,
                TransportProfile.Parse(profileFields.Select(x=>x.Text.Length==0?null:x.Text).ToArray()));
            if((Result.Fingerprint!=null||previous?.Fingerprint!=null)&&
                (trustEdited||previous==null||previous.Variant()!=Result.Variant())&&pinConsent.IsChecked!=true){
                Result=null;ShowError("请核对服务端地址、端口、证书名和绑定方式。确认信任变更后再保存。");return;
            }
            Finish(true);
        }
        catch (ArgumentException ex)
        {
            ShowError(string.IsNullOrWhiteSpace(ex.Message) ? "输入无效，请检查后重试。" : ex.Message);
        }
    }

    void Finish(bool saved)
    {
        if (!saved) Result = null;
        try { DialogResult = saved; }
        catch (InvalidOperationException) { Close(); }
    }

    void ShowError(string message)
    {
        errorText.Text = message;
        errorText.Visibility = Visibility.Visible;
        errorText.BringIntoView();
    }
}
