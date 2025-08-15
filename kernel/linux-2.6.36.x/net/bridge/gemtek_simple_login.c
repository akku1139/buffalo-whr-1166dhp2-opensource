#include <linux/version.h>
#include <linux/config.h>
#include <linux/proc_fs.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/time.h>
#include <asm/uaccess.h>
#include "gemtek_simple_login.h"

unsigned char accept_mac_message[MAX_LOG_MAC][64] = {0};
unsigned char accept_mac[MAX_LOG_MAC][6] = {0};
unsigned char log_mac[MAX_LOG_MAC][6] = { 0 };
unsigned int log_timer[MAX_LOG_MAC]= { 0};
unsigned int disconn_timer[MAX_LOG_MAC] = {0};
unsigned int disconn_trigger[MAX_LOG_MAC] = {0};
unsigned char lan_mac[6] = {0x00, 0x1c, 0xdf, 0xa4, 0x40, 0xd2};
unsigned long lan_ip_add=0;
unsigned int check_mssid_mode=0;
struct timer_list Timeout;
char *log_message;
char *log_admin_message;
char empty_mac[6] = {0};
int accept_mac_login = 0;
void add_accept_mac_array(char *buf);

char access_time_mac[MAX_LOG_MAC][2][64] = {0};
int working =0;

//#if	LINUX_VERSION_CODE > KERNEL_VERSION ( 2 , 4 , 0 )
#if 0
extern void	localtime ( const time_t *timepr , struct tm *r );
#else
/* seconds per day */
#define	SPD			24*60*60
void		localtime ( const time_t *timepr , struct tm *r )
{
	int			flag = 0 , index = 0;
	time_t		i , timep;
	unsigned int		__spm [ 12 ] =
		{ 0,
		  (31),
		  (31+28),
		  (31+28+31),
		  (31+28+31+30),
		  (31+28+31+30+31),
		  (31+28+31+30+31+30),
		  (31+28+31+30+31+30+31),
		  (31+28+31+30+31+30+31+31),
		  (31+28+31+30+31+30+31+31+30),
		  (31+28+31+30+31+30+31+31+30+31),
		  (31+28+31+30+31+30+31+31+30+31+30),
		};
	register time_t		work;
	
	timep = (*timepr); //- (sys_tz.tz_minuteswest * 60);
	work = timep % (SPD);
	r->tm_sec = work % 60 ; work /= 60;
	r->tm_min = work % 60 ; r->tm_hour = work / 60;
	work = timep / (SPD);
	r->tm_wday = ( 4 + work ) %7;
	for ( i = 1970 ; ; ++i ) {
		register		time_t	k = (!(i%4) && ((i%100) || !(i%400)))?366:365;
		if ( work>k )
			work -= k;
		else {
			if ( k == 366 )
				flag = 1;
			else
				flag = 0;
			break;
		}
	}
	r->tm_year = i - 1900;
	if ( 1 == flag ) {
		// printk ( "localtime DEBUG: flag=1, adding one day for Feb.\n" );
		for ( index = 2 ; index < 12 ; index++ )
			__spm [ index ] += 1;
	}
	for ( i = 11 ; i && __spm[i] > work ; --i ) ;
	r->tm_mon = i;
	r->tm_mday = work - __spm[i] + 1;
	return;
}
#endif		/* end of (LINUX_VERSION_CODE < KERNEL_VERSION ( 2 , 4 , 36 )) */

unsigned char		*NumberToMonth ( unsigned int MonthNumber )
{
	unsigned char	*MonthString = NULL;
	MonthString = "Dec";

	if ( 1 == MonthNumber ) {
		MonthString = "Jan";
	} else if ( 2 == MonthNumber ) {
		MonthString = "Feb";
	} else if ( 3 == MonthNumber ) {
		MonthString = "Mar";
	} else if ( 4 == MonthNumber ) {
		MonthString = "Apr";
	} else if ( 5 == MonthNumber ) {
		MonthString = "May";
	} else if ( 6 == MonthNumber ) {
		MonthString = "Jun";
	} else if ( 7 == MonthNumber ) {
		MonthString = "Jul";
	} else if ( 8 == MonthNumber ) {
		MonthString = "Aug";
	} else if ( 9 == MonthNumber ) {
		MonthString = "Sep";
	} else if ( 10 == MonthNumber ) {
		MonthString = "Oct";
	} else if ( 11 == MonthNumber ) {
		MonthString = "Nov";
	} else if ( 12 == MonthNumber ) {
		MonthString = "Dec";
	}

	return	MonthString;
}

void TimeoutReset(void)
{
	struct timeval kerneltimeval;
	time_t packet_local_time;
	int i,z;
	int logout_year = 0;
	struct tm logout_time[MAX_LOG_MAC];	/* time human readable */
	
	for(i = 0;i< MAX_LOG_MAC;i++)
	{
		
		if(log_timer[i] == -1)
		{
			//printk("log_timer=[%d], accept_mac[%d]= %02X %02X %02X %02X %02X %02X!\n",log_timer[i], accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
			continue;
		}
		DEBUGP("accept_mac[%d]= %02X %02X %02X %02X %02X %02X!\n",i, accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
		if(!memcmp(accept_mac[i], empty_mac, 6))
		{
				DEBUGP("accept_mac=empty_mac\n");
		}
		else
		{
			if(disconn_trigger[i]==1)
				disconn_timer[i]++;
			log_timer[i]++;
			//printk("log_timer[%d]=%d TIME_OUT_TIMER is %d\n",i,log_timer[i], TIME_OUT_TIMER);
			//printk("accept_mac[%d]= %02X %02X %02X %02X %02X %02X!\n",i, accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
			DEBUGP("log_timer[%d]=%d\n",i,log_timer[i]);
				
			if(log_timer[i]>TIME_OUT_TIMER || disconn_timer[i] > TIME_OUT_DISCONN )
			{
				DEBUGP("log_timer[%d]>TIME_OUT_TIMER\n",i);

				for(z = 0;z< MAX_LOG_MAC;z++)
				{
					if(memcmp(accept_mac[i], log_mac[z], 6)==0)
					{	do_gettimeofday(&kerneltimeval);
						packet_local_time = kerneltimeval.tv_sec;
						localtime ( &packet_local_time , &logout_time[i] );
						/* adjusting the data for human reading */
						if ( 100 <= logout_time[i].tm_year ) {
							logout_year = logout_time[i].tm_year - 100 + 2000;
						} else if ( 100 > logout_time[i].tm_year ) {
							logout_year = logout_time[i].tm_year + 1900;
						}
						sprintf(log_message, "%s%d-%s-%d %d:%d:%d => %02X:%02X:%02X:%02X:%02X:%02X was logout\n", log_message, logout_year, NumberToMonth ( logout_time[i].tm_mon + 1 ), logout_time[i].tm_mday, logout_time[i].tm_hour, logout_time[i].tm_min, logout_time[i].tm_sec
																																																		,accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
						
						DEBUGP("accept_mac[%d]= %02X %02X %02X %02X %02X %02X!\n",i, accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
						DEBUGP("log_mac[%d]= %02X %02X %02X %02X %02X %02X!\n",z, log_mac[z][0], log_mac[z][1], log_mac[z][2], log_mac[z][3], log_mac[z][4], log_mac[z][5]);
						memcpy(log_mac[z],empty_mac,6);
						memcpy(accept_mac[i],empty_mac,6);
						DEBUGP("accept_mac[%d]= %02X %02X %02X %02X %02X %02X!\n",i, accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
						DEBUGP("log_mac[%d]= %02X %02X %02X %02X %02X %02X!\n",z, log_mac[z][0], log_mac[z][1], log_mac[z][2], log_mac[z][3], log_mac[z][4], log_mac[z][5]);
						log_timer[i]=0;
						disconn_timer[i]=0;
						break;
					}
				}
			}
		}
	}

	
	return;
}

void TimeoutCheck(unsigned long data)
{
	DEBUGP("TimeoutCheck\n");
	TimeoutReset();
	Timeout.expires = jiffies + HZ;
	add_timer(&Timeout);
	return;
}

struct proc_dir_entry *br_create_proc_read_write_entry(const char *name,
				mode_t mode, struct proc_dir_entry *base, 			
	read_proc_t *read_proc, write_proc_t *write_proc, void * data)
{
	struct proc_dir_entry *res=create_proc_entry(name,mode,base);
	if (res) {
		res->read_proc=read_proc;
		res->write_proc=write_proc;
		res->data=data;
	}
	return res;
}

void macaddr_to_6byte(char* macstr, unsigned char* macaddr) 
{ 
	int i; 
	char *tmp, *endptr;

	tmp = macstr;
	for(i = 0; i < 6; ++i)
	{
		macaddr[i] = simple_strtoul(tmp, &endptr, 16);
		tmp = endptr + 1;
	}
}

int PROC_read_proc(char *buf, char **start, off_t off, unsigned long count,  int *eof, void *data)
{
	u32 ret = 0;
	DEBUGP("get %lu byte.\n", count);
	sprintf(buf, "%d\n", ret);
	return 1;
}
void add_accept_mac_array(char *buf)
{
	struct timeval kerneltimeval;
	time_t packet_local_time;
	int i ,z,ret;
	unsigned char check_mac[9] = {0};
  char username[20] = {0};
  char password[20] = {0};
  char mac_addr[20] = {0};
//  char *tmpbuf = NULL;
	int login_year = 0;
	struct tm login_time[MAX_LOG_MAC];	/* time human readable */
	
	sscanf(buf, "%s %s %s", username, password, mac_addr);
	macaddr_to_6byte(mac_addr,check_mac);
	DEBUGP("check_mac MAC=[%02X] [%02X] [%02X] [%02X] [%02X] [%02X]xxx\n", check_mac[0], check_mac[1], check_mac[2], check_mac[3], check_mac[4], check_mac[5]);	
	for(i = 0;i< MAX_LOG_MAC;i++)
	{
		DEBUGP("i=%d =%02X %02X %02X %02X %02X %02X\n",i,accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
		if(!memcmp(check_mac,accept_mac[i],6))
		{
				if( !strcmp(username ,"non_computer") && !strcmp(password ,"non_computer") ) log_timer[i]= -1;
				else log_timer[i]= 0;
				do_gettimeofday(&kerneltimeval);
				packet_local_time = kerneltimeval.tv_sec;
				localtime ( &packet_local_time , &login_time[i] );
				/* adjusting the data for human reading */
				if ( 100 <= login_time[i].tm_year ) {
					login_year = login_time[i].tm_year - 100 + 2000;
				} else if ( 100 > login_time[i].tm_year ) {
					login_year = login_time[i].tm_year + 1900;
				}
				if( log_timer[i] != -1 )
				{
					sprintf(accept_mac_message[i],"%d-%s-%d %d:%d:%d => %s:%s login from",login_year, NumberToMonth ( login_time[i].tm_mon + 1 ), login_time[i].tm_mday, login_time[i].tm_hour, login_time[i].tm_min, login_time[i].tm_sec
																																															, username, password);
					sprintf(access_time_mac[i][0],"%02X:%02X:%02X:%02X:%02X:%02X",accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
					sprintf(access_time_mac[i][1],"%d-%s-%d %d:%d:%d",login_year, NumberToMonth ( login_time[i].tm_mon + 1 ), login_time[i].tm_mday, login_time[i].tm_hour, login_time[i].tm_min, login_time[i].tm_sec);
				}
				sprintf(log_message, "%s%d-%s-%d %d:%d:%d => %s:%s login from %02X:%02X:%02X:%02X:%02X:%02X\n", log_message, login_year, NumberToMonth ( login_time[i].tm_mon + 1 ), login_time[i].tm_mday, login_time[i].tm_hour, login_time[i].tm_min, login_time[i].tm_sec																																											, username, password
																																															,accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
				ret=-1;
				break;
		}
		else
			ret=0;
		
	}
	if(ret==0)
	{
			DEBUGP("Add Mac in array......\n");
			for(z = 0;z< MAX_LOG_MAC;z++)
			{
					 if(!memcmp(empty_mac,accept_mac[z],6))
					 {
					 		accept_mac_login = 1; //for check login or not;
					 		/* do not timeout the non_computer MAC, keep log_timer=-1 */
					 		if( !strcmp(username ,"non_computer") && !strcmp(password ,"non_computer") ) log_timer[z]= -1;
					 		
printk("memcpy(accept_mac[z], check_mac, 6)\n");
				memcpy(accept_mac[z], check_mac, 6);
								DEBUGP("Accept MAC z=%d =%02X %02X %02X %02X %02X %02X\n",z ,accept_mac[z][0], accept_mac[z][1], accept_mac[z][2], accept_mac[z][3], accept_mac[z][4], accept_mac[z][5]);
				do_gettimeofday(&kerneltimeval);
				packet_local_time = kerneltimeval.tv_sec;
				localtime ( &packet_local_time , &login_time[z] );
				/* adjusting the data for human reading */
				if ( 100 <= login_time[z].tm_year ) {
					login_year = login_time[z].tm_year - 100 + 2000;
				} else if ( 100 > login_time[z].tm_year ) {
					login_year = login_time[z].tm_year + 1900;
				}
				if( log_timer[z] != -1 )
				{
					sprintf(accept_mac_message[z],"%d-%s-%d %d:%d:%d => %s:%s login from",login_year, NumberToMonth ( login_time[z].tm_mon + 1 ), login_time[z].tm_mday, login_time[z].tm_hour, login_time[z].tm_min, login_time[z].tm_sec
																																															, username, password);
					sprintf(access_time_mac[z][0],"%02X:%02X:%02X:%02X:%02X:%02X",accept_mac[z][0], accept_mac[z][1], accept_mac[z][2], accept_mac[z][3], accept_mac[z][4], accept_mac[z][5]);
					sprintf(access_time_mac[z][1],"%d-%s-%d %d:%d:%d",login_year, NumberToMonth ( login_time[z].tm_mon + 1 ), login_time[z].tm_mday, login_time[z].tm_hour, login_time[z].tm_min, login_time[z].tm_sec);
				}
				sprintf(log_message, "%s%d-%s-%d %d:%d:%d => %s:%s login from %02X:%02X:%02X:%02X:%02X:%02X\n", log_message, login_year, NumberToMonth ( login_time[z].tm_mon + 1 ), login_time[z].tm_mday, login_time[z].tm_hour, login_time[z].tm_min, login_time[z].tm_sec																																											, username, password
																																															,accept_mac[z][0], accept_mac[z][1], accept_mac[z][2], accept_mac[z][3], accept_mac[z][4], accept_mac[z][5]);
				//sprintf(log_message, "%s%d-%s-%d %d:%d:%d : %02X:%02X:%02X:%02X:%02X:%02X\n", log_message, login_year, NumberToMonth ( login_time[z].tm_mon + 1 ), login_time[z].tm_mday, login_time[z].tm_hour, login_time[z].tm_min, login_time[z].tm_sec
					//																																										,accept_mac[z][0], accept_mac[z][1], accept_mac[z][2], accept_mac[z][3], accept_mac[z][4], accept_mac[z][5]);
								break;
						}
						
			}
				
	}
	if(ret!=0)
			DEBUGP("Add accept MAC fail\n");
			
	return;
}

void del_accept_mac_array(char *buf)
{
	struct timeval kerneltimeval;
	time_t packet_local_time;
	int i ,ret;
	unsigned char check_mac[9] = {0};
	int logout_year = 0;
	struct tm logout_time[MAX_LOG_MAC];	/* time human readable */
	
	macaddr_to_6byte(buf,check_mac);
	DEBUGP("check_mac MAC=[%02X] [%02X] [%02X] [%02X] [%02X] [%02X]xxx\n", check_mac[0], check_mac[1], check_mac[2], check_mac[3], check_mac[4], check_mac[5]);	
	for(i = 0;i< MAX_LOG_MAC;i++)
	{
		
		if(!memcmp(check_mac,accept_mac[i],6))
		{
			// Has same MAC try to erase mac
				ret=-1;
			do_gettimeofday(&kerneltimeval);
			packet_local_time = kerneltimeval.tv_sec;
			localtime ( &packet_local_time , &logout_time[i] );
			/* adjusting the data for human reading */
			if ( 100 <= logout_time[i].tm_year ) {
				logout_year = logout_time[i].tm_year - 100 + 2000;
			} else if ( 100 > logout_time[i].tm_year ) {
				logout_year = logout_time[i].tm_year + 1900;
			}
			sprintf(log_message, "%s%d-%s-%d %d:%d:%d => %02X:%02X:%02X:%02X:%02X:%02X was logout\n", log_message, logout_year, NumberToMonth ( logout_time[i].tm_mon + 1 ), logout_time[i].tm_mday, logout_time[i].tm_hour, logout_time[i].tm_min, logout_time[i].tm_sec
																																															,accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
				
				memcpy(accept_mac[i],empty_mac,6);
				log_timer[i] = 0;
				DEBUGP("i=%d =%02X %02X %02X %02X %02X %02X\n",i,accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
				DEBUGP("DEL accept MAC Success\n");
				
				break;
				
		}
		else
			ret=0;
		
	}
	
	if(ret==0)
			DEBUGP("DEL accept MAC fail\n");
			
	return;
}
int PROC_ADD_LAN_IP_proc(struct file *file, const void *buffer,  unsigned long count, void *data)
{
	int len = 0;
	char buf[20]={0};


	len = count;

	if(copy_from_user(buf, buffer, len))
	{
		DEBUGP("fail.\n");		
		return -EFAULT;
	}
	
	sscanf(buf,"%x",&lan_ip_add);
	
	return len;
	
} 
int PROC_ADD_MAC_proc(struct file *file, const void *buffer,  unsigned long count, void *data)
{
	int len = 0;
	char buf[60]={0};


	len = count;

	if(copy_from_user(buf, buffer, len))
	{
		DEBUGP("fail.\n");		
		return -EFAULT;
	}
	 
	add_accept_mac_array(buf);
	
	return len;
	
} 
int PROC_CHECK_MSSID_MODE_proc(struct file *file, const void *buffer,  unsigned long count, void *data)
{
	int len = 0;
	char buf[20]={0};

	len = count;

	if(copy_from_user(buf, buffer, len))
	{
		DEBUGP("fail.\n");		
		return -EFAULT;
	}
	sscanf(buf,"%d",&check_mssid_mode);
	
	return len;
} 


int PROC_DEL_MAC_proc(struct file *file, const void *buffer,  unsigned long count, void *data)
{
	int len = 0;
	char buf[20]={0};


	len = count;

	if(copy_from_user(buf, buffer, len))
	{
		DEBUGP("fail.\n");		
		return -EFAULT;
	}
	 
	del_accept_mac_array(buf);
	
	return len;
	
} 

int PROC_ADD_LAN_MAC_proc(struct file *file, const void *buffer,  unsigned long count, void *data)
{
	int len = 0;
	char buf[20]={0};


	len = count;

	if(copy_from_user(buf, buffer, len))
	{
		DEBUGP("fail.\n");		
		return -EFAULT;
	}
	 
	macaddr_to_6byte(buf,lan_mac);
	DEBUGP("lan_mac MAC=[%02X] [%02X] [%02X] [%02X] [%02X] [%02X]xxx\n", lan_mac[0], lan_mac[1], lan_mac[2], lan_mac[3], lan_mac[4], lan_mac[5]);	
	
	return len;
	
	
} 


int PROC_ADD_DISCONN_MAC_proc(struct file *file, const void *buffer,  unsigned long count, void *data)
{
	int len = 0;
	char buf[20]={0};
	char tmp_mac[6]= {0};
	int i;
	
	
	len = count;

	if(copy_from_user(buf, buffer, len))
	{
		DEBUGP("fail.\n");		
		return -EFAULT;
	}
	 
	macaddr_to_6byte(buf,tmp_mac);
	
	for( i=0; i < MAX_LOG_MAC; i++)
	{
		if(!memcmp(tmp_mac, &accept_mac[i][0],6))
		{
			disconn_trigger[i]=1;
			break;
		}
	}
	return len;
	
	
} 



int PROC_SHOW_LOG_MAC_proc(char *buf, char **start, off_t off, unsigned long count,  int *eof, void *data)
{
	int len = 0;
	char empty_mac[6] = {0};
	int i;
	char tmp_buf[2048] = {0};
	int index = 0;
	
	for(i = 0;i< MAX_LOG_MAC;i++)
	{
		
		if(!memcmp(log_mac[i], empty_mac, 6))
		{
			
		}
		else
		{
			char mac_buf[30] = {0};
			sprintf(mac_buf, "%02X:%02X:%02X:%02X:%02X:%02X\n",log_mac[i][0], log_mac[i][1], log_mac[i][2], log_mac[i][3], log_mac[i][4], log_mac[i][5]);	
			memcpy(tmp_buf + index, mac_buf, 18);
			index += 18;
		}
	}
	
	len =sprintf(buf, "%s",tmp_buf);
	return len;

}

int PROC_SHOW_MAC_proc(char *buf, char **start, off_t off, unsigned long count,  int *eof, void *data)
{
	int len = 0;
	char empty_mac[6] = {0};
	int i;
	char tmp_buf[2048] = {0};
	int index = 0;
	
	for(i = 0;i< MAX_LOG_MAC;i++)
	{
		
		if(!memcmp(empty_mac,accept_mac[i],6))
		{
			
		}
		else	{
			char mac_buf[30] = {0};
			sprintf(mac_buf, "%02X:%02X:%02X:%02X:%02X:%02X %d %03d\n",accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5], disconn_trigger[i],disconn_timer[i] );				
			memcpy(tmp_buf + index, mac_buf, 24);
			index += 24;
		}
	}
	
	len =sprintf(buf, "%s",tmp_buf);
	return len;

} 

int PROC_LOG_SHOW_proc(char *buf, char **start, off_t off, unsigned long count,  int *eof, void *data)
{
	int len = 0;
	while(strlen(log_message) >= 4096)
	{
        if(strchr(log_message,'\n') != 0)
        {
			sprintf(log_message, "%s", (strchr(log_message,'\n') + 1));
        }
    }

	len = sprintf(buf, "%s", log_message);
	
	return len;
} 
int PROC_access_time_proc(char *buf, char **start, off_t off, unsigned long count,  int *eof, void *data)
{
	
	int len = 0;
	int i = 0;
	sprintf(buf,"");
	char buf2[64] = {0};
	for(i=0;i<MAX_LOG_MAC;i++)
	{
		sprintf(buf2,"%02X:%02X:%02X:%02X:%02X:%02X", accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
		if(strcmp(buf2,access_time_mac[i][0]))
		{	
			strcpy(access_time_mac[i][1],"");
		}
		sprintf(access_time_mac[i][0],"%s",buf2);
		if(strcmp(access_time_mac[i][1],""))
		{
			len = sprintf(buf,"%s%s %s\n", buf, access_time_mac[i][0],access_time_mac[i][1]);
		}
	}
	
	return len;
} 
void set_access_time(char *buf_in){             

        struct timeval kerneltimeval;
		time_t packet_local_time;
        struct tm access_time;
        int access_time_year = 0;
        char buf[512] = {0};
        strcpy(buf,buf_in);

        if(buf != NULL && strlen(buf)==17 && strcmp(buf,"FF:FF:FF:FF:FF:FF")){
                int i =0;
                int k =0;
                char time_sec[128] = {0};
                do_gettimeofday(&kerneltimeval);
                packet_local_time = kerneltimeval.tv_sec;
                localtime ( &packet_local_time , &access_time );
                if ( 100 <= access_time.tm_year ) {
                                        access_time_year = access_time.tm_year - 100 + 2000;
                                } else if ( 100 > access_time.tm_year ) {
                                        access_time_year = access_time.tm_year + 1900;
                                }
                sprintf(time_sec, "%d-%s-%d %d:%d:%d", access_time_year, NumberToMonth ( access_time.tm_mon + 1 ), access_time.tm_mday, access_time.tm_hour, access_time.tm_min, access_time.tm_sec);
                for(i=0;i<MAX_LOG_MAC;i++){
                        if(!strcmp(access_time_mac[i],buf))
                        {
                                strcpy(access_time_mac[i][1], time_sec); 							
                        }
                }
        }       
}


int PROC_log_admin_proc(char *buf, char **start, off_t off, unsigned long count,  int *eof, void *data)
{
	
	int len = 0;
	int i = 0;
	memset(log_admin_message,0,10240);
	for(i=0;i<MAX_LOG_MAC;i++)
	{
		if(log_timer[i] != -1 && memcmp(accept_mac[i], empty_mac, 6) != 0)
		{
			sprintf(log_admin_message, "%s%s %02X:%02X:%02X:%02X:%02X:%02X\n", log_admin_message,accept_mac_message[i],accept_mac[i][0], accept_mac[i][1], accept_mac[i][2], accept_mac[i][3], accept_mac[i][4], accept_mac[i][5]);
		}
	}
	
	while(strlen(log_admin_message) >= 4096)
	{
		if(strchr(log_admin_message,'\n') != 0)
		{
			sprintf(log_admin_message, "%s", (strchr(log_admin_message,'\n') + 1));
		}
	}
	len = sprintf(buf, "%s", log_admin_message);
	
	return len;
} 