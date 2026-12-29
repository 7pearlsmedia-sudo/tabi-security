import javax.swing.*;
import javax.swing.border.*;
import java.awt.*;
import java.awt.event.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;
import java.util.function.*;
import java.util.regex.*;

public final class TabiSecurity extends JFrame {
    static final Color BG=new Color(12,16,27), PANEL=new Color(22,29,44), EDGE=new Color(39,49,68),
        TEXT=new Color(236,241,250), MUTED=new Color(151,165,188), PURPLE=new Color(143,111,250),
        GREEN=new Color(76,218,170), AMBER=new Color(249,183,92);
    static final String VERSION="0.5.1";
    static final boolean WINDOWS=System.getProperty("os.name").toLowerCase(Locale.ROOT).startsWith("windows");
    static final Path STORE=Path.of(System.getProperty("user.home"),".tabi-security-051");
    final JPanel pages=new JPanel(new CardLayout());
    final JLabel engine=new JLabel("Not checked"), clam=new JLabel("Unknown"), yara=new JLabel("Unknown"),
        status=new JLabel("Ready"), last=new JLabel("No scan this session"), result=new JLabel("Not scanned");
    final JTextArea scanLog=area(), activity=area(), inventory=area(), integrity=area(), setupLog=area();
    final JTextField distro=new JTextField("Ubuntu",18);
    final JProgressBar busy=new JProgressBar();
    final List<JButton> actions=new ArrayList<>();
    final Properties hashes=new Properties();
    final ExecutorService worker=Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"Tabi worker");t.setDaemon(true);return t;});
    boolean running=false;
    String activeDistro="Ubuntu";
    Path lastFolder=Path.of(System.getProperty("user.home"));
    record Run(int code,String output,boolean timedOut) {}
    record ScanSummary(String state,String files,String infected) {}
    @FunctionalInterface interface Job {void run() throws Exception;}

    public static void main(String[] args) throws Exception {
        if(args.length>0 && args[0].equals("--self-test")) { selfTest();return; }
        if(GraphicsEnvironment.isHeadless()) {System.err.println("A desktop session is required.");return;}
        SwingUtilities.invokeLater(()->new TabiSecurity().setVisible(true));
    }
    TabiSecurity() {
        super("Tabi Security | "+VERSION);
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        addWindowListener(new WindowAdapter(){public void windowClosing(WindowEvent e){
            if(running){JOptionPane.showMessageDialog(TabiSecurity.this,"An operation is running. Please wait for it to finish.","Tabi Security",JOptionPane.INFORMATION_MESSAGE);return;}
            worker.shutdown();dispose();
        }});
        setSize(1320,840);setMinimumSize(new Dimension(990,650));setLocationRelativeTo(null);
        UIManager.put("OptionPane.background",PANEL);UIManager.put("Panel.background",PANEL);
        UIManager.put("OptionPane.messageForeground",TEXT);
        JPanel shell=new JPanel(new BorderLayout());shell.setBackground(BG);setContentPane(shell);
        JPanel side=vertical();side.setPreferredSize(new Dimension(218,0));side.setBackground(PANEL);
        side.setBorder(new EmptyBorder(25,18,18,18));
        JLabel brand=label("TABi  /  SECURITY",21,true);brand.setForeground(PURPLE);side.add(brand);
        side.add(label("Endpoint inspection",12,false));side.add(Box.createVerticalStrut(38));
        String[] names={"Overview","File scanner","System activity","File integrity","Engine setup","History"};
        for(String name:names){JButton b=button(name,false);b.setAlignmentX(LEFT_ALIGNMENT);b.setMaximumSize(new Dimension(200,44));b.addActionListener(e->showPage(name));side.add(b);side.add(Box.createVerticalStrut(9));}
        side.add(Box.createVerticalGlue());side.add(label("LOCAL WORKSPACE",11,true));side.add(label("Version "+VERSION,12,false));
        side.add(Box.createVerticalStrut(8));side.add(label("Keep your antivirus enabled.",12,false));shell.add(side,BorderLayout.WEST);
        JPanel content=new JPanel(new BorderLayout(0,12));content.setBackground(BG);content.setBorder(new EmptyBorder(18,22,18,22));shell.add(content,BorderLayout.CENTER);
        JPanel top=new JPanel(new BorderLayout());top.setOpaque(false);top.add(label("Security workspace",20,true),BorderLayout.WEST);top.add(label(System.getProperty("os.name")+"  /  Local device",12,false),BorderLayout.EAST);content.add(top,BorderLayout.NORTH);
        pages.setBackground(BG);content.add(pages,BorderLayout.CENTER);
        pages.add(overview(),"Overview");pages.add(scanner(),"File scanner");pages.add(system(),"System activity");
        pages.add(integrityPage(),"File integrity");pages.add(setup(),"Engine setup");pages.add(history(),"History");
        JPanel foot=new JPanel(new BorderLayout(12,0));foot.setOpaque(false);status.setForeground(MUTED);foot.add(status,BorderLayout.CENTER);busy.setPreferredSize(new Dimension(140,12));busy.setForeground(PURPLE);busy.setBackground(EDGE);foot.add(busy,BorderLayout.EAST);content.add(foot,BorderLayout.SOUTH);
        loadData();showPage("Overview");if(WINDOWS)SwingUtilities.invokeLater(this::checkEngines);
    }
    static JLabel label(String s,int size,boolean bold){JLabel l=new JLabel(s);l.setFont(new Font("Segoe UI",bold?Font.BOLD:Font.PLAIN,size));l.setForeground(bold?TEXT:MUTED);return l;}
    static JPanel vertical(){JPanel p=new JPanel();p.setLayout(new BoxLayout(p,BoxLayout.Y_AXIS));p.setBackground(BG);return p;}
    static JPanel panel(){JPanel p=new JPanel(new BorderLayout(10,10));p.setBackground(PANEL);p.setBorder(new CompoundBorder(new LineBorder(EDGE,1,true),new EmptyBorder(16,18,16,18)));return p;}
    static JTextArea area(){JTextArea a=new JTextArea();a.setEditable(false);a.setFont(new Font(Font.MONOSPACED,Font.PLAIN,13));a.setForeground(TEXT);a.setBackground(PANEL);a.setCaretColor(TEXT);a.setMargin(new Insets(12,12,12,12));return a;}
    static JScrollPane scroll(JTextArea a){JScrollPane s=new JScrollPane(a);s.setBorder(new LineBorder(EDGE));return s;}
    static JButton button(String name,boolean primary){JButton b=new JButton(name);b.setFont(new Font("Segoe UI",Font.BOLD,13));b.setBackground(primary?PURPLE:EDGE);b.setForeground(TEXT);b.setFocusPainted(false);b.setBorder(new EmptyBorder(11,14,11,14));b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));return b;}
    JButton action(String name,boolean primary,Runnable cb){JButton b=button(name,primary);b.addActionListener(e->cb.run());actions.add(b);return b;}
    static JPanel row(Component... cs){JPanel p=new JPanel(new FlowLayout(FlowLayout.LEFT,9,0));p.setOpaque(false);for(Component c:cs)p.add(c);return p;}
    static JPanel heading(String title,String subtitle){JPanel p=vertical();p.add(label(title,29,true));p.add(Box.createVerticalStrut(5));p.add(label(subtitle,13,false));p.setBorder(new EmptyBorder(4,0,13,0));return p;}
    JPanel base(String title,String sub){JPanel p=new JPanel(new BorderLayout(12,12));p.setBackground(BG);p.add(heading(title,sub),BorderLayout.NORTH);return p;}
    static JPanel card(String title,JLabel value,String sub){JPanel p=panel();p.add(label(title,14,true),BorderLayout.NORTH);value.setForeground(TEXT);value.setFont(new Font("Segoe UI",Font.BOLD,23));p.add(value,BorderLayout.CENTER);p.add(label(sub,12,false),BorderLayout.SOUTH);return p;}
    JPanel overview(){
        JPanel p=base("Overview","Local inspection powered by WSL. No cloud account required.");
        JPanel body=vertical();JPanel hero=panel();JPanel copy=vertical();copy.setOpaque(false);
        JLabel text=label("Inspect your device",30,true);text.setForeground(TEXT);copy.add(label("ON-DEMAND SECURITY",12,true));copy.add(Box.createVerticalStrut(8));copy.add(text);copy.add(Box.createVerticalStrut(8));copy.add(label("Run scans on accessible files while keeping your existing antivirus active.",14,false));copy.add(Box.createVerticalStrut(18));copy.add(row(action("Quick scan",true,this::quick),action("Check engines",false,this::checkEngines)));
        hero.add(copy,BorderLayout.CENTER);hero.add(new Shield(),BorderLayout.EAST);hero.setMaximumSize(new Dimension(Integer.MAX_VALUE,220));body.add(hero);body.add(Box.createVerticalStrut(14));
        JPanel cards=new JPanel(new GridLayout(1,3,12,0));cards.setOpaque(false);cards.add(card("WSL connection",engine,"Selected distribution"));cards.add(card("ClamAV",clam,"Signature-based scanner"));cards.add(card("YARA",yara,"Custom pattern rules"));cards.setMaximumSize(new Dimension(Integer.MAX_VALUE,134));body.add(cards);body.add(Box.createVerticalStrut(14));
        JPanel lastPanel=panel();lastPanel.add(label("Latest scan",17,true),BorderLayout.NORTH);JPanel values=vertical();values.setOpaque(false);last.setForeground(MUTED);result.setForeground(TEXT);result.setFont(new Font("Segoe UI",Font.BOLD,21));values.add(result);values.add(Box.createVerticalStrut(8));values.add(last);values.add(Box.createVerticalStrut(12));values.add(label("A clean result is not proof of system safety.",13,false));lastPanel.add(values);body.add(lastPanel);body.add(Box.createVerticalGlue());p.add(body);return p;
    }
    static final class Shield extends JComponent{
        Shield(){setPreferredSize(new Dimension(170,165));}
        protected void paintComponent(Graphics g){Graphics2D a=(Graphics2D)g.create();a.setRenderingHint(RenderingHints.KEY_ANTIALIASING,RenderingHints.VALUE_ANTIALIAS_ON);
            int x=getWidth()/2,y=getHeight()/2;a.setColor(new Color(43,38,77));a.fillOval(x-69,y-69,138,138);a.setColor(PURPLE);a.setStroke(new BasicStroke(3));a.drawOval(x-60,y-60,120,120);
            java.awt.geom.Path2D q=new java.awt.geom.Path2D.Double();q.moveTo(x,y-36);q.lineTo(x+31,y-24);q.lineTo(x+29,y+7);q.quadTo(x+20,y+28,x,y+39);q.quadTo(x-20,y+28,x-29,y+7);q.lineTo(x-31,y-24);q.closePath();a.draw(q);a.drawLine(x-13,y,x-3,y+10);a.drawLine(x-3,y+10,x+16,y-10);a.dispose();}
    }
    JPanel scanner(){JPanel p=base("File scanner","Scan with ClamAV or run your own trusted YARA rules.");JPanel inner=panel();inner.add(row(action("Quick: Downloads",true,this::quick),action("Custom scan",false,()->chooseScan(false)),action("Drive scan",false,this::full),action("YARA scan",false,()->chooseScan(true))),BorderLayout.NORTH);inner.add(scroll(scanLog));inner.add(label("Read-only scan. Locked files, exclusions and engine limits can reduce coverage.",12,false),BorderLayout.SOUTH);p.add(inner);return p;}
    JPanel system(){JPanel p=base("System activity","Read-only inventory of local processes and network connections.");JPanel b=panel();b.add(row(action("Process snapshot",true,this::processes),action("Network snapshot",false,this::network)),BorderLayout.NORTH);b.add(scroll(inventory));b.add(label("Connections and processes are not automatically classified as malicious.",12,false),BorderLayout.SOUTH);p.add(b);return p;}
    JPanel integrityPage(){JPanel p=base("File integrity","Create a SHA-256 reference for a file you trust and compare it later.");JPanel b=panel();b.add(row(action("Record trusted hash",true,()->hashFile(true)),action("Verify file",false,()->hashFile(false))),BorderLayout.NORTH);b.add(scroll(integrity));b.add(label("References are local and not tamper-proof; this detects changes, not malicious intent.",12,false),BorderLayout.SOUTH);p.add(b);return p;}
    JPanel setup(){JPanel p=base("Engine setup","Connect to your installed Ubuntu distribution. No Docker changes.");JPanel b=panel();
        JPanel controls=vertical();controls.setOpaque(false);distro.setBackground(EDGE);distro.setForeground(TEXT);distro.setCaretColor(TEXT);
        controls.add(row(label("WSL distribution",13,true),distro,action("Check",true,this::checkEngines)));controls.add(Box.createVerticalStrut(9));controls.add(row(action("Install packages",false,this::install),action("Update signatures",false,this::update)));b.add(controls,BorderLayout.NORTH);b.add(scroll(setupLog));b.add(label("Package changes require confirmation. Antivirus settings are never altered.",12,false),BorderLayout.SOUTH);p.add(b);return p;}
    JPanel history(){JPanel p=base("History","Local operation records. No telemetry or file uploads.");JPanel b=panel();b.add(scroll(activity));b.add(label("Stored in "+STORE,12,false),BorderLayout.SOUTH);p.add(b);return p;}
    void showPage(String name){((CardLayout)pages.getLayout()).show(pages,name);}
    static void ui(Runnable r){SwingUtilities.invokeLater(r);}
    static void append(JTextArea a,String s){ui(()->{a.append(s+"\n");if(a.getDocument().getLength()>1200000){try{a.getDocument().remove(0,200000);}catch(Exception ignored){}}a.setCaretPosition(a.getDocument().getLength());});}
    void record(String s){String entry=Instant.now()+"  "+s;append(activity,entry);try{Files.createDirectories(STORE);Files.writeString(STORE.resolve("history.log"),entry+System.lineSeparator(),StandardOpenOption.CREATE,StandardOpenOption.APPEND);}catch(IOException e){append(activity,"Could not save history: "+e.getMessage());}}
    void loadData(){try{Files.createDirectories(STORE);Path h=STORE.resolve("history.log");if(Files.isRegularFile(h)){try(InputStream in=Files.newInputStream(h)){activity.setText(new String(in.readNBytes(500000),StandardCharsets.UTF_8));}}Path f=STORE.resolve("hashes.properties");if(Files.isRegularFile(f))try(InputStream in=Files.newInputStream(f)){hashes.load(in);}}catch(Exception e){activity.setText("Local data unavailable: "+e.getMessage());}}
    void start(String name,JTextArea out,Job job){
        if(running)return;if(!distro.getText().strip().matches("[A-Za-z0-9._-]{1,80}")){JOptionPane.showMessageDialog(this,"Use a valid WSL distribution name, such as Ubuntu.");return;}
        activeDistro=distro.getText().strip();running=true;distro.setEnabled(false);actions.forEach(b->b.setEnabled(false));status.setText(name+" ...");busy.setIndeterminate(true);
        worker.submit(()->{try{job.run();}catch(Exception e){append(out,"ERROR: "+e.getMessage());record(name+" failed: "+e.getMessage());}finally{ui(()->{running=false;distro.setEnabled(true);actions.forEach(b->b.setEnabled(true));busy.setIndeterminate(false);status.setText("Ready — review operation output");});}});
    }
    static String winTool(String name){String root=System.getenv("SystemRoot");return Path.of(root==null?"C:\\Windows":root,"System32",name).toString();}
    List<String> wsl(boolean root,String... args){if(!WINDOWS)throw new IllegalStateException("Windows with WSL is required for this operation.");
        ArrayList<String> cmd=new ArrayList<>(List.of(winTool("wsl.exe"),"-d",activeDistro));if(root)cmd.addAll(List.of("-u","root"));cmd.add("--exec");cmd.addAll(List.of(args));return cmd;}
    static Run run(List<String> cmd,long seconds,Consumer<String> sink) throws Exception {
        Process p=new ProcessBuilder(cmd).redirectErrorStream(true).start();p.getOutputStream().close();StringBuilder output=new StringBuilder(); 
        Thread reader=new Thread(()->{try(BufferedReader br=new BufferedReader(new InputStreamReader(p.getInputStream(),StandardCharsets.UTF_8))){String s;while((s=br.readLine())!=null){s=s.replace("\u0000","");if(output.length()>600000)output.delete(0,200000);output.append(s).append('\n');if(sink!=null)sink.accept(s);}}catch(IOException ignored){}},"output reader");
        reader.setDaemon(true);reader.start();boolean ended=p.waitFor(seconds,TimeUnit.SECONDS);if(!ended){p.destroy();if(!p.waitFor(3,TimeUnit.SECONDS))p.destroyForcibly();}reader.join(3000);if(reader.isAlive())throw new IOException("Output did not close; operation outcome unknown.");return new Run(ended?p.exitValue():-1,output.toString(),!ended);
    }
    Run stream(List<String> cmd,long timeout,JTextArea a)throws Exception{return run(cmd,timeout,s->append(a,s));}
    static String first(String s){return s.lines().filter(l->!l.isBlank()).findFirst().orElse("Unknown").strip();}
    void checkEngines(){showPage("Engine setup");setupLog.setText("");start("Checking engines",setupLog,()->{
        Run r=stream(wsl(false,"/usr/bin/true"),35,setupLog);if(r.code()!=0){ui(()->{engine.setText("Unavailable");clam.setText("Unknown");yara.setText("Unknown");});throw new IOException("WSL connection failed. Check distribution name.");}
        ui(()->engine.setText("Connected"));
        Run c=stream(wsl(false,"clamscan","--version"),40,setupLog);Run y=stream(wsl(false,"yara","--version"),40,setupLog);
        String cv=c.code()==0?first(c.output()).split("/")[0].replace("ClamAV ",""):"Not ready";String yv=y.code()==0?first(y.output()):"Not ready";
        ui(()->{clam.setText(cv);yara.setText(yv);});record("Engine check: ClamAV "+cv+", YARA "+yv);});}
    boolean confirm(String s){return JOptionPane.showConfirmDialog(this,s,"Confirm operation",JOptionPane.OK_CANCEL_OPTION,JOptionPane.WARNING_MESSAGE)==JOptionPane.OK_OPTION;}
    void install(){if(!confirm("Install clamav, clamav-freshclam and yara from the selected Ubuntu repositories as WSL root?\nAPT may wait up to 10 minutes for an existing update. No Windows security settings are changed."))return;
        setupLog.setText("");start("Installing packages",setupLog,()->{Run a=stream(wsl(true,"apt-get","update"),600,setupLog);if(a.code()!=0)throw new IOException("APT update failed: "+a.code());Run b=stream(wsl(true,"apt-get","-o","DPkg::Lock::Timeout=600","install","-y","clamav","clamav-freshclam","yara"),2400,setupLog);record("Package installation exit "+b.code());if(b.code()!=0)throw new IOException("Install did not complete; review APT output.");append(setupLog,"Done. Click Check to refresh engine status.");});}
    void update(){if(!confirm("Request the ClamAV service to update signatures (or run freshclam if the service is inactive)?"))return;setupLog.setText("");start("Updating signatures",setupLog,()->{
        Run service=run(wsl(false,"systemctl","is-active","clamav-freshclam"),30,null);
        if(service.code()==0){append(setupLog,"FreshClam service is active and manages updates automatically. Restarting it to request a fresh check.");Run r=stream(wsl(true,"systemctl","restart","clamav-freshclam"),90,setupLog);if(r.code()!=0)throw new IOException("FreshClam service restart failed.");append(setupLog,"Service restarted; check signature version after it completes.");}
        else {Run r=stream(wsl(true,"freshclam"),600,setupLog);if(r.code()!=0)throw new IOException("FreshClam did not complete. An updater may already be running.");}
        record("Signature update requested");});}
    Path choose(boolean dirs,String title){JFileChooser c=new JFileChooser(lastFolder.toFile());c.setDialogTitle(title);c.setFileSelectionMode(dirs?JFileChooser.FILES_AND_DIRECTORIES:JFileChooser.FILES_ONLY);if(c.showOpenDialog(this)!=JFileChooser.APPROVE_OPTION)return null;Path p=c.getSelectedFile().toPath().toAbsolutePath().normalize();if(p.getParent()!=null)lastFolder=p.getParent();return p;}
    void quick(){Path p=Path.of(System.getProperty("user.home"),"Downloads");if(!Files.isDirectory(p)){chooseScan(false);return;}scan(p,null);}
    void full(){if(!WINDOWS){JOptionPane.showMessageDialog(this,"Drive scan requires Windows.");return;}Path p=Path.of(System.getenv().getOrDefault("SystemDrive","C:")+"\\");if(confirm("Scan accessible files under "+p+"? This can take hours and skip locked files. No data will be removed."))scan(p,null);}
    void chooseScan(boolean useYara){Path rule=null;if(useYara){rule=choose(false,"Select a trusted YARA rule file");if(rule==null)return;}Path target=choose(true,"Choose a file or folder to scan");if(target!=null)scan(target,rule);}
    String convert(Path p)throws Exception{Run r=run(wsl(false,"wslpath","-a","-u",p.toString()),30,null);String s=r.output().strip();if(r.code()!=0||!s.startsWith("/")||s.contains("\n"))throw new IOException("Cannot resolve Windows path in WSL: "+p);return s;}
    void scan(Path target,Path rule){showPage("File scanner");scanLog.setText("Target: "+target+"\n");result.setText("Scan in progress");last.setText(target.toString());start("Scanning",scanLog,()->{
        try{String path=convert(target);Run r;if(rule==null){r=stream(wsl(false,"clamscan","-r","-i","--",path),21600,scanLog);ScanSummary sum=summarize(r);append(scanLog,"Result: "+sum.state()+" | scanned: "+sum.files()+" | detections: "+sum.infected());ui(()->{result.setText(sum.state());result.setForeground(r.code()==1?AMBER:TEXT);last.setText("Scanned "+sum.files()+"  /  detections "+sum.infected());});record("ClamAV "+sum.state()+" | "+target+" | files "+sum.files()+" | detections "+sum.infected());}
        else {r=stream(wsl(false,"yara","-r",convert(rule),path),21600,scanLog);String out=r.timedOut()?"YARA timed out":r.code()==0?"YARA finished — review matches":"YARA failed; review output";append(scanLog,out);ui(()->{result.setText(out);last.setText(target.toString());});record(out+" | "+target);}
        }catch(Exception e){ui(()->result.setText("Scan failed / incomplete"));throw e;}});}
    static String metric(String s,String key){Matcher m=Pattern.compile("(?im)^"+Pattern.quote(key)+":\\s*(\\d+)").matcher(s);return m.find()?m.group(1):"Unknown";}
    static ScanSummary summarize(Run r){String files=metric(r.output(),"Scanned files"), hits=metric(r.output(),"Infected files"), errors=metric(r.output(),"Total errors");
        boolean partial=r.timedOut()||r.code()==2||(!errors.equals("Unknown")&&!errors.equals("0"))||Pattern.compile("(?im)(^ERROR:|^WARNING:|: (?:ERROR|WARNING)$|Permission denied|Access is denied)").matcher(r.output()).find();
        String state=r.code()==1?(partial?"Detections; scan incomplete":"Detections found"):r.code()==0&&!partial&&!files.equals("0")&&!files.equals("Unknown")&&hits.equals("0")?"No detections reported":"Scan incomplete / review output";return new ScanSummary(state,files,hits);}
    void processes(){inventory.setText("");start("Process snapshot",inventory,()->{StringBuilder s=new StringBuilder(String.format("%-10s %s%n","PID","EXECUTABLE"));List<ProcessHandle> all=ProcessHandle.allProcesses().sorted(Comparator.comparingLong(ProcessHandle::pid)).toList();for(ProcessHandle p:all)s.append(String.format("%-10d %s%n",p.pid(),p.info().command().orElse("[not accessible]")));append(inventory,s.toString());record("Process snapshot: "+all.size()+" visible processes");});}
    void network(){inventory.setText("");start("Network snapshot",inventory,()->{if(!WINDOWS)throw new IOException("Windows netstat required.");Run r=stream(List.of(winTool("netstat.exe"),"-ano"),60,inventory);record("Network snapshot exit "+r.code());});}
    void hashFile(boolean save){Path p=choose(false,"Select file");if(p==null)return;if(save&&!confirm("Record the current file hash as trusted? Only do this for a verified clean file."))return;integrity.setText("");start("SHA-256",integrity,()->{
        String h=sha256(p);String key=p.toAbsolutePath().normalize().toString();append(integrity,p+"\nSHA-256: "+h);
        if(save){hashes.setProperty(key,h);Files.createDirectories(STORE);Path tmp=Files.createTempFile(STORE,"hashes",".tmp");try(OutputStream out=Files.newOutputStream(tmp)){hashes.store(out,"Local user-approved references");}Files.move(tmp,STORE.resolve("hashes.properties"),StandardCopyOption.REPLACE_EXISTING);append(integrity,"Reference saved.");record("Hash baseline saved: "+p);}
        else {String old=hashes.getProperty(key);String msg=old==null?"No reference found.":old.equals(h)?"Matches stored reference.":"CHANGED since reference.";append(integrity,msg);record("Hash verification: "+msg+" "+p);}});}
    static String sha256(Path p)throws Exception{MessageDigest d=MessageDigest.getInstance("SHA-256");try(InputStream in=Files.newInputStream(p)){byte[] b=new byte[65536];int n;while((n=in.read(b))!=-1)d.update(b,0,n);}return HexFormat.of().formatHex(d.digest());}
    static void require(boolean b,String name){if(!b)throw new AssertionError(name);System.out.println("PASS "+name);}
    static void selfTest()throws Exception{
        require(summarize(new Run(0,"Scanned files: 2\nInfected files: 0\n",false)).state().startsWith("No detections"),"clean summary");
        require(summarize(new Run(1,"Scanned files: 2\nInfected files: 1\n",false)).state().startsWith("Detections"),"detection summary");
        require(summarize(new Run(2,"Scanned files: 1\nInfected files: 0",false)).state().startsWith("Scan incomplete"),"engine error");
        require(summarize(new Run(0,"Scanned files: 0\nInfected files: 0",false)).state().startsWith("Scan incomplete"),"empty result");
        require(summarize(new Run(0,"Scanned files: 2\nInfected files: 0\nTotal errors: 1",false)).state().startsWith("Scan incomplete"),"partial result");
        require(summarize(new Run(-1,"",true)).state().startsWith("Scan incomplete"),"timeout result");
        Path t=Files.createTempFile("tabi-test",".txt");try{Files.writeString(t,"abc");require(sha256(t).equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),"SHA-256");}finally{Files.delete(t);}
        Run p=run(List.of(Path.of(System.getProperty("java.home"),"bin",WINDOWS?"java.exe":"java").toString(),"-version"),15,null);require(p.code()==0&&p.output().contains("version"),"process execution");
    }
}
