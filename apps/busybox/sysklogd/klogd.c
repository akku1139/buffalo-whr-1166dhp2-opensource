/* vi: set sw=4 ts=4: */
/*
 * Mini klogd implementation for busybox
 *
 * Copyright (C) 2001 by Gennady Feldman <gfeldman@gena01.com>.
 * Changes: Made this a standalone busybox module which uses standalone
 *					syslog() client interface.
 *
 * Copyright (C) 1999-2004 by Erik Andersen <andersen@codepoet.org>
 *
 * Copyright (C) 2000 by Karl M. Hegbloom <karlheg@debian.org>
 *
 * "circular buffer" Copyright (C) 2000 by Gennady Feldman <gfeldman@gena01.com>
 *
 * Maintainer: Gennady Feldman <gfeldman@gena01.com> as of Mar 12, 2001
 *
 * Licensed under the GPL v2 or later, see the file LICENSE in this tarball.
 */

#include "libbb.h"
#include <syslog.h>
#include <sys/klog.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/fcntl.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <arpa/inet.h>
//GTK +++ 2013.10.02 for Guest port porting
#include "../../nvram/nvram_lib.h"
//GTK --- 2013.10.02 for Guest port porting
#define WIFI_UNASO_ARP 1

static void klogd_signal(int sig)
{
	/* FYI: cmd 7 is equivalent to setting console_loglevel to 7
	 * via klogctl(8, NULL, 7). */
	klogctl(7, NULL, 0); /* "7 -- Enable printk's to console" */
	klogctl(0, NULL, 0); /* "0 -- Close the log. Currently a NOP" */
	syslog(LOG_NOTICE, "klogd: exiting");
	kill_myself_with_sig(sig);
}

#ifdef WIFI_UNASO_ARP
/* Charlie add 2009.3.25 */
static void deleteArpRule(char *ip)
{
	struct arpreq {
           struct sockaddr   arp_pa;     /* protocol address */
           struct sockaddr   arp_ha;     /* hardware address */
           int               arp_flags;  /* flags */
           struct sockaddr   arp_netmask;
           char              arp_dev[16];
       };
        struct arpreq arpreq;
        struct sockaddr_in *si;
        struct in_addr ina;
        int s=0,result=0;

        s = socket(AF_INET, SOCK_DGRAM, 0);
        bzero(&arpreq, sizeof(arpreq));
        arpreq.arp_pa.sa_family = AF_INET;
        si = (struct sockaddr_in *) &arpreq.arp_pa;
        memset(si, 0, sizeof(struct sockaddr_in));
        si->sin_family = AF_INET;
        ina.s_addr = inet_addr(ip);
        arpreq.arp_flags = ATF_COM | ATF_PERM;
        memcpy(&si->sin_addr, (char *)&ina, sizeof(struct in_addr));
        if (s!=0)
        {
                result=ioctl(s, SIOCDARP, (caddr_t)&arpreq);
                close(s);
        }
}

void addMACtable(char mac[])
{
	FILE *fp;
	int i, flag=0;
	char s[32], cmd[256];
	
	if (access("/tmp/wirelessMAC",F_OK)==-1)
		system("echo MAC >> /tmp/wirelessMAC");
	
	fp = fopen("/tmp/wirelessMAC","r");
	
	if(fp==NULL)
		return ;	
	
	memset(s, 0x00, sizeof(s));	
	memset(cmd, 0x00, sizeof(cmd));	
	
	for (i=0;i<17;i++)
	{
		if (mac[i]>=65 && mac[i]<=90)
			mac[i]+=32;
	}	
	
	while(fscanf(fp, "%s", s) != EOF)
	{		
		if(!strcasecmp(s, mac))		
		{
			flag = 1;
			break;
		}	
		else
			memset(s, 0x00, sizeof(s));	
	}
	fclose(fp);	
	
	
	if (!flag)
	{
		sprintf(cmd, "echo %s >> /tmp/wirelessMAC", mac);
		system(cmd);
	}
}

static void checkLogToDeleteArp(char *wmsg)
{
    char logmsg[7][256];
    char arptbl[6][128];
    char buffer[256], cmd[128];
    FILE *arp_flag=NULL;
	int i=0,get_flag=0,aged_flag=0;
    
    memset(logmsg,0x00,sizeof(logmsg));
    memset(arptbl,0x00,sizeof(arptbl));
    memset(buffer,0x00,sizeof(buffer)); 
	
	if(strstr(wmsg, "disassociated:"))
	{
//Gemtek +++ for EC multicast
		if(strstr(wmsg, "aged-out"))
		{
			aged_flag = 1;
			sscanf(wmsg,"%s %s %s %s %s %s %s", logmsg[0], logmsg[1], logmsg[2] ,logmsg[3], logmsg[4], logmsg[5], logmsg[6]);
		}
		else
//Gemtek --- for EC multicast
			sscanf(wmsg,"%s %s %s %s", logmsg[0], logmsg[1], logmsg[2] ,logmsg[3]);
	}
	else
	{
		if(strstr(wmsg, "deauthenticated:") == NULL)
		sscanf(wmsg,"%s %s %s %s %s", logmsg[0], logmsg[1], logmsg[2] ,logmsg[3], logmsg[4]);	
	}
	
	if (!strcmp(logmsg[2],"associated"))
	{			
		addMACtable(logmsg[4]);
//Gemtek +++ for EC multicast
		if( strcmp(nvram_safe_get("IgmpSnoopingMac"), "") )	//not include buffalo packet or BUFFALO_IE_DATATYPE_BBSBU_MCASTTRANS[0]
		{
			memset(cmd,0x00,sizeof(cmd));
			sprintf(cmd, "echo %s,0 > /proc/snoop_mac", nvram_safe_get("IgmpSnoopingMac"));
			system(cmd);
			nvram_set("IgmpSnoopingMac","");
		}
		else	//has buffalo packet or BUFFALO_IE_DATATYPE_BBSBU_MCASTTRANS[1]
		{
			memset(cmd,0x00,sizeof(cmd));
			sprintf(cmd, "echo %s,1 > /proc/snoop_mac", nvram_safe_get("IgmpSnoopingMac2"));
			system(cmd);
			nvram_set("IgmpSnoopingMac2","");
		}
	}
	
	if (!strcmp(logmsg[2],"disassociated:") || !strcmp(logmsg[5],"disassociated:") )
	{
		if( aged_flag == 1)
		{
			memset(cmd,0x00,sizeof(cmd));
			sprintf(cmd, "echo %s,3 > /proc/snoop_mac", logmsg[6]);
			system(cmd);
		}
		else
		{			
			memset(cmd,0x00,sizeof(cmd));
			sprintf(cmd, "echo %s,3 > /proc/snoop_mac", logmsg[3]);
			system(cmd);
		}
		return;
	}
	else
		return;
//Gemtek --- for EC multicast

	for (i=0;i<17;i++)
	{
		if (logmsg[3][i]>=65 && logmsg[3][i]<=90)
			logmsg[3][i]+=32;
	}
	system("cp /proc/net/arp /tmp/pnarp");
    arp_flag = fopen("/tmp/pnarp","r");
    if (arp_flag==NULL)
        return;
	while (fgets(buffer, sizeof(buffer), arp_flag))    
    {		
		for (i=0;i<strlen(buffer);i++)
		{
			if (buffer[i]>=65 && buffer[i]<=90)
				buffer[i]+=32;
		}		
       
        if (strstr(buffer,logmsg[3])!=NULL)
        {
			get_flag=1;
            break;
        }
        else
            memset(buffer,0x00,sizeof(buffer));
    }
    fclose(arp_flag);
	
	if (get_flag)
	{
		sscanf(buffer,"%s %s %s %s %s %s",arptbl[0],arptbl[1],arptbl[2],arptbl[3],arptbl[4],arptbl[5]);
		deleteArpRule(arptbl[0]);
	}
}
#endif

#define log_buffer bb_common_bufsiz1
enum {
	KLOGD_LOGBUF_SIZE = sizeof(log_buffer),
	OPT_LEVEL      = (1 << 0),
	OPT_FOREGROUND = (1 << 1),
};

void parse_log(char *log,char *log_modify)//Gemtek +++ 20130816 Change iptables log format
{
	char protocol[64]={0}, src_ip[64]={0}, dst_ip[64]={0}, src_port[64]={0}, dst_port[64]={0}, interface[64]={0};
  char log_tmp[256]={0};
  char *tmp;
  char *p;
  char test[64]={0};
  char log_modify_tmp[256]={0};
  strcpy(log_tmp,log);
  tmp = strstr(log_tmp,"IN=");
  if(tmp)
	{
		tmp+=3;
		p = strtok(tmp," ");//get interface
	  strcpy(interface,p);
	}
	strcpy(log_tmp,log);
	tmp = strstr(log_tmp,"SRC=");
	if(tmp)
	{
		tmp+=4;
		p = strtok(tmp," ");//get src_ip
	  strcpy(src_ip,p);
	}
	strcpy(log_tmp,log);
	tmp = strstr(log_tmp,"DST=");
	if(tmp)
	{
		tmp+=4;
		p = strtok(tmp," ");//get dst_ip
	  strcpy(dst_ip,p);
	}
	strcpy(log_tmp,log);
	tmp = strstr(log_tmp,"PROTO=");
	if(tmp)
	{
		tmp+=6;
		p = strtok(tmp," ");//get protocol
	  strcpy(protocol,p);
	}
	strcpy(log_tmp,log);
	tmp = strstr(log_tmp,"SPT=");
	if(tmp)
	{
		tmp+=4;
		p = strtok(tmp," ");//get src_port
	  strcpy(src_port,p);
	}
	strcpy(log_tmp,log);
	tmp = strstr(log_tmp,"DPT=");
	if(tmp)
	{
		tmp+=4;
		p = strtok(tmp," ");//get dst_port
	  strcpy(dst_port,p);
	}
	if( strlen(protocol)>0 && strlen(src_ip)>0 && strlen(dst_ip)>0 && strlen(src_port)>0 && strlen(dst_port)>0 && strlen(interface)>0 )
	{
		if(!strcmp(interface,"br0"))
			sprintf(log_modify,"%s connection denied from %s:%s to %s:%s (%s)",protocol,src_ip,src_port,dst_ip,dst_port,interface);
		else
		  sprintf(log_modify,"%s connection rejected from %s:%s to %s:%s (%s)",protocol,src_ip,src_port,dst_ip,dst_port,interface);	
	}
	else if( !strcmp(protocol,"ICMP") && strlen(src_ip)>0 && strlen(dst_ip)>0 && strlen(interface)>0 )
	{
		sprintf(log_modify,"%s connection denied from %s:%s to %s:%s (%s)",protocol,src_ip,"n/a",dst_ip,"n/a",interface);
	}
}

void Add_packet_num(int a)
{
	char valuec[3],cmd[100];
	int valuei;
	memset(valuec,0x00, sizeof(valuec));
	memset(cmd,0x00, sizeof(cmd));						
	if (a==0)
		strcpy(valuec, nvram_safe_get("HTTPLANAccessEnablePacket"));
	else if (a==1)	
		strcpy(valuec, nvram_safe_get("HTTPWLANAccessEnablePacket"));
	valuei = atoi(valuec);
	valuei++;
	if (a==0)
		sprintf(cmd,"nvram set HTTPLANAccessEnablePacket=%d",valuei);						
	else if (a==1)	
		sprintf(cmd,"nvram set HTTPWLANAccessEnablePacket=%d",valuei);
	system(cmd);	
}

int klogd_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int klogd_main(int argc UNUSED_PARAM, char **argv)
{
	int i = 0;
	char *start;
	int opt;
	char log_modify[256];
//GTK +++ 2013.10.02 for Guest port porting
	char wlanMAC[32]={0};
	char * wlanPtr;
	char gpTmp[128];
//GTK --- 2013.10.02 for Guest port porting

	opt = getopt32(argv, "c:n", &start);
	if (opt & OPT_LEVEL) {
		/* Valid levels are between 1 and 8 */
		i = xatou_range(start, 1, 8);
	}
	if (!(opt & OPT_FOREGROUND)) {
		bb_daemonize_or_rexec(DAEMON_CHDIR_ROOT, argv);
	}

	openlog("kernel", 0, LOG_KERN);

	bb_signals(0
		+ (1 << SIGINT)
		+ (1 << SIGTERM)
		, klogd_signal);
	signal(SIGHUP, SIG_IGN);

	/* "Open the log. Currently a NOP" */
	klogctl(1, NULL, 0);

	/* "printk() prints a message on the console only if it has a loglevel
	 * less than console_loglevel". Here we set console_loglevel = i. */
	if (i)
		klogctl(8, NULL, i);

	syslog(LOG_NOTICE, "klogd started: %s", bb_banner);
	/* Note: this code does not detect incomplete messages
	 * (messages not ending with '\n' or just when kernel
	 * generates too many messages for us to keep up)
	 * and will split them in two separate lines */
	while (1) {
		int n;
		int priority;

		/* "2 -- Read from the log." */
		n = klogctl(2, log_buffer, KLOGD_LOGBUF_SIZE - 1);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			syslog(LOG_ERR, "klogd: error %d in klogctl(2): %m",
					errno);
			break;
		}
		log_buffer[n] = '\n';
		i = 0;
		while (i < n) {
			priority = LOG_INFO;
			start = &log_buffer[i];
			if (log_buffer[i] == '<') {
				i++;
				// kernel never ganerates multi-digit prios
				//priority = 0;
				//while (log_buffer[i] >= '0' && log_buffer[i] <= '9') {
				//	priority = priority * 10 + (log_buffer[i] - '0');
				//	i++;
				//}
				if (isdigit(log_buffer[i])) {
					priority = (log_buffer[i] - '0');
					i++;
				}
				if (log_buffer[i] == '>')
					i++;
				start = &log_buffer[i];
			}
			while (log_buffer[i] != '\n')
				i++;
			log_buffer[i] = '\0';
			{	/* Filter log */
					if( strstr(start,"IPFILTER")!= NULL )//LAN->WAN DROP REJECT ACCEPT
					{
						openlog("FILTER", LOG_ODELAY, LOG_USER);
						//Gemtek +++ 20130816 Change iptables log format
						if(strstr(start,"IPFILTER_DROP"))
						{
							memset(log_modify,0,sizeof(log_modify));
							parse_log(start,log_modify);
						  start=log_modify;
						}
						else if(strstr(start,"IPFILTER_REJECT"))
						{
							memset(log_modify,0,sizeof(log_modify));
							parse_log(start,log_modify);
						  start=log_modify;
						}
						else
						  start = start + strlen("IPFILTER");
						syslog(LOG_INFO, "%s", start);
                        openlog("kernel", LOG_NDELAY, LOG_USER);
					}					
					else if( strstr(start,"FIREW")!= NULL )//NBT PING IDENT ACCESS
					{
						openlog("FIREWALL", LOG_ODELAY, LOG_USER);
						//Gemtek +++ 20130816 Change iptables log format
						if(strstr(start,"FIREW_DROP"))
						{
							memset(log_modify,0,sizeof(log_modify));
							parse_log(start,log_modify);
						  start=log_modify;
						}
						else if(strstr(start,"FIREWALL"))
						{
							memset(log_modify,0,sizeof(log_modify));
							parse_log(start,log_modify);
							start=log_modify;							
						}
						else
							start = start + strlen("FIREW");
						syslog(LOG_INFO, "%s", start);
                        openlog("kernel", LOG_NDELAY, LOG_USER);
					}
					else if( strstr(start,"NAT")!= NULL )//Port forward
					{
						openlog("NAT", LOG_ODELAY, LOG_USER);
						start = start + strlen("NAT");
						syslog(LOG_INFO, "%s", start);
                        openlog("kernel", LOG_NDELAY, LOG_USER);
					}
					else if( strstr(start,"WIRELESS:")!= NULL )//WIRELESS
                    {
                        openlog("WIRELESS", LOG_ODELAY, LOG_USER);
                        start = start + strlen("WIRELESS:");
//GTK +++ 2013.10.02 for Guest port porting
						
						// For the guestport isolation in bridge mode
						if(!strcmp(nvram_safe_get("RouterMode"),"0"))
						{
#ifdef A_BAND
							if((wlanPtr=strstr(start,"rai"))!=NULL)
							{
								if(wlanPtr[3]=='0' || wlanPtr[3]=='1' || wlanPtr[3]=='2')
								{
									if((wlanPtr=strstr(start,"successfully"))!=NULL)
									{
										wlanPtr+= strlen("successfully: ");
										memcpy(wlanMAC, wlanPtr,17);
										sprintf(gpTmp,"iptables -I FORWARD -m mac --mac-source %s -o br1 -j DROP", wlanMAC);
										system(gpTmp);
									}
									if((wlanPtr=strstr(start,"disassociated"))!=NULL)
									{
										wlanPtr+= strlen("disassociated: ");
										memcpy(wlanMAC, wlanPtr,17);
										sprintf(gpTmp,"iptables -D FORWARD -m mac --mac-source %s -o br1 -j DROP", wlanMAC);
										system(gpTmp);
									}
									if(strstr(start,"deauthenticated")!=NULL)
									{
										wlanPtr= start + strlen(start)-17;
										memcpy(wlanMAC, wlanPtr,17);
										sprintf(gpTmp,"iptables -D FORWARD -m mac --mac-source %s -o br1 -j DROP", wlanMAC);
										system(gpTmp);
									}
									
								}
							}
							else
#endif
							if((wlanPtr=strstr(start,"ra"))!=NULL)
							{
								if(wlanPtr[2]=='0' || wlanPtr[2]=='1' || wlanPtr[2]=='2')
								{
									if((wlanPtr=strstr(start,"successfully"))!=NULL)
									{
										wlanPtr+= strlen("successfully: ");
										memcpy(wlanMAC, wlanPtr,17);
										sprintf(gpTmp,"iptables -I FORWARD -m mac --mac-source %s -o br1 -j DROP", wlanMAC);
										system(gpTmp);
									}
									if((wlanPtr=strstr(start,"disassociated"))!=NULL)
									{
										wlanPtr+= strlen("disassociated: ");
										memcpy(wlanMAC, wlanPtr,17);
										sprintf(gpTmp,"iptables -D FORWARD -m mac --mac-source %s -o br1 -j DROP", wlanMAC);
										system(gpTmp);
									}
									if(strstr(start,"deauthenticated")!=NULL)
									{
										wlanPtr= start + strlen(start)-17;
										memcpy(wlanMAC, wlanPtr,17);
										sprintf(gpTmp,"iptables -D FORWARD -m mac --mac-source %s -o br1 -j DROP", wlanMAC);
										system(gpTmp);
									}
									
								}
							}
						}						
//GTK --- 2013.10.02 for Guest port porting
                        syslog(LOG_INFO, "%s", start);
                        openlog("kernel", LOG_NDELAY, LOG_USER);
						checkLogToDeleteArp(start);
                    }
					else if( strstr(start,"AUTH:")!= NULL )//WLAN AUTH
                    {
                        openlog("AUTH", LOG_ODELAY, LOG_USER);
                        start = start + strlen("AUTH:");
                        syslog(LOG_INFO, "%s", start);
                        openlog("kernel", LOG_NDELAY, LOG_USER);
                    }					
					else if( strstr(start,"Add Lan log:")!= NULL )
					{
						if (!strcmp("1",nvram_safe_get("LogAccessEnable")))
						{							
							openlog("FILTER", LOG_ODELAY, LOG_USER);
							start = start + strlen("Add Lan log:");
							if (!strcmp(nvram_safe_get("RouterMode"),"1"))
								syslog(LOG_INFO, "Airstation search denied from %s to %s", start, nvram_safe_get("LanIPAddr"));
							else	
							{
								if (!strcmp(nvram_safe_get("BrMethod"),"0"))								
									syslog(LOG_INFO, "Airstation search denied from %s to %s", start, nvram_safe_get("sh_1"));
								else 	
								syslog(LOG_INFO, "Airstation search denied from %s to %s", start, nvram_safe_get("BrLanIPAddr"));
							}	
							openlog("kernel", LOG_NDELAY, LOG_USER);
						}	
						Add_packet_num(0);	
					}
					else if( strstr(start,"Add WLan log")!= NULL )
					{
						if (!strcmp("1",nvram_safe_get("LogAccessEnable")))
						{
							openlog("FILTER", LOG_ODELAY, LOG_USER);    
							start = start + strlen("Add WLan log:");
							int i=0;
							for (i=0;i<strlen(start);i++)
							{
								if ((*(start+i)>'9' || *(start+i)<'0') && *(start+i)!='.')
								{
									*(start+i) = '\0';
									break;
								}	
							}
							if (!strcmp(nvram_safe_get("RouterMode"),"1"))
								syslog(LOG_INFO, "Airstation search denied from %s to %s", start, nvram_safe_get("LanIPAddr"));
							else	
							{
								if (!strcmp(nvram_safe_get("BrMethod"),"0"))								
									syslog(LOG_INFO, "Airstation search denied from %s to %s", start, nvram_safe_get("sh_1"));
								else 	
									syslog(LOG_INFO, "Airstation search denied from %s to %s", start, nvram_safe_get("BrLanIPAddr"));
							}	
							openlog("kernel", LOG_NDELAY, LOG_USER);
						}
						Add_packet_num(1);							
					}	
          else if( strstr(start,"GTKDFS_delete")!= NULL )//WIRELESS
          {
            system("rm -r /tmp/dfs_block");
          }
          else if( strstr(start,"GTKDFS:")!= NULL )//WIRELESS
          {
          	memset(log_modify,0,sizeof(log_modify));
            start = start + strlen("GTKDFS:");
            sprintf(log_modify, "echo '%s' >> /tmp/dfs_block", start);
            system(log_modify);
          }
          else if( strstr(start,"GTKApcliAccessMac:")!= NULL )
          {
            start = start + strlen("GTKApcliAccessMac:");
          	nvram_set("ApcliAccessMac",start);
          }
//Gemtek +++ for EC multicast
          else if( strstr(start,"GTKIgmpSnoopingMac:")!= NULL )
          {
            start = start + strlen("GTKIgmpSnoopingMac:");
          	nvram_set("IgmpSnoopingMac",start);
          }
		  else if( strstr(start,"GTKIgmpSnoopingMac2:")!= NULL )
          {
            start = start + strlen("GTKIgmpSnoopingMac2:");
          	nvram_set("IgmpSnoopingMac2",start);
          }
//Gemtek --- for EC multicast

			}/* Chris End */

			//syslog(priority, "%s", start);
			i++;
		}
	}

	return EXIT_FAILURE;
}
