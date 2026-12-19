use sund_app::Studio;
fn run(s:&mut Studio,node:&str,line:&str)->String{
 let out=s.terminal(node,line,false).unwrap().output;
 assert!(!out.last().is_some_and(|l|l.starts_with('%')),"{line} {:?}",out.last());
 out.join("\n")
}
#[test]
fn relay(){
 let mut s=Studio::relay_lab().unwrap();
 assert!(s.grade().unwrap().contains("Score 0/10"));
 for line in ["enable","conf t","interface gi0/0","ip helper-address 192.0.2.2","end"]{run(&mut s,"R0",line);}
 let report=s.grade().unwrap();assert!(report.contains("Score 10/10"),"{report}");
 assert!(run(&mut s,"R0","show ip dhcp relay").contains("GigabitEthernet0/0 helper address 192.0.2.2"));
 assert!(run(&mut s,"R0","show run").contains("ip helper-address 192.0.2.2"));
 let mut s=Studio::open("relay.sbf",&s.doc.to_sbf().unwrap()).unwrap().0;
 let out=run(&mut s,"PC0","ipconfig /dhcp");assert!(out.contains("10.10.0.2"),"{out}");
 assert!(s.net.log().entries().any(|e|e.text.contains("giaddr 10.10.0.1")));
 assert!(run(&mut s,"R1","show ip dhcp binding").contains("10.10.0.2"));
 assert!(run(&mut s,"PC0","ping library.example").ends_with("(0% loss)"));
 for line in ["enable","conf t","interface gi0/0","no ip helper-address 192.0.2.2","end"]{run(&mut s,"R0",line);}
 assert!(s.grade().unwrap().contains("Score 0/10"));
}
