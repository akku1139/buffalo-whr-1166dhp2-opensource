#define WL1_IFNAME "ra0"
#define WL2_IFNAME "ra1"
#define LAN_IFNAME "br0"
#define WL3_IFNAME "ra3"
#define GP_IFNAME  "br1"

#if 0
#define DEBUGP(format, args...) printk(KERN_EMERG "%s:%s: " format, __FILE__, __FUNCTION__, ## args)
#else
#define DEBUGP(x, args...)
#endif

#if 0
#define DEBUGHONE(format, args...) printk(KERN_EMERG "%s:%s: " format, __FILE__, __FUNCTION__, ## args)
#else
#define DEBUGHONE(x, args...)
#endif

#define MAX_LOG_MAC 64
//#define TIME_OUT_TIMER 3600 
#define TIME_OUT_TIMER 		86400  //timeout to 24hr 
#define TIME_OUT_DISCONN 	3600

#if 0
struct tm
{
	int tm_sec;                   /* Seconds.     [0-60] (1 leap second) */
	int tm_min;                   /* Minutes.     [0-59] */
	int tm_hour;                  /* Hours.       [0-23] */
	int tm_mday;                  /* Day.         [1-31] */
	int tm_mon;                   /* Month.       [0-11] */
	int tm_year;                  /* Year - 1900.  */
	int tm_wday;                  /* Day of week. [0-6] */
	int tm_yday;                  /* Days in year.[0-365] */
	int tm_isdst;                 /* DST.         [-1/0/1]*/

	long int tm_gmtoff;           /* we don't care, we count from GMT */
	const char *tm_zone;          /* we don't care, we count from GMT */
};
#endif

struct proc_dir_entry *br_create_proc_read_write_entry(const char *name,
				mode_t mode, struct proc_dir_entry *base, 			
	read_proc_t *read_proc, write_proc_t *write_proc, void * data);

extern int PROC_ADD_MAC_proc(struct file *file, const void *buffer,  unsigned long count, void *data);
extern int PROC_ADD_LAN_IP_proc(struct file *file, const void *buffer,  unsigned long count, void *data);
extern int PROC_DEL_MAC_proc(struct file *file, const void *buffer,  unsigned long count, void *data);
extern int PROC_SHOW_MAC_proc(char *buf, char **start, off_t off, unsigned long count, int *eof, void *data);
extern int PROC_SHOW_LOG_MAC_proc(char *buf, char **start, off_t off, unsigned long count, int *eof, void *data);
extern int PROC_ADD_LAN_MAC_proc(struct file *file, const void *buffer,  unsigned long count, void *data);
extern int PROC_ADD_DISCONN_MAC_proc(struct file *file, const void *buffer,  unsigned long count, void *data);
extern int PROC_CHECK_MSSID_MODE_proc(struct file *file, const void *buffer,  unsigned long count, void *data);
extern void	localtime ( const time_t *timepr , struct tm *r );
extern void TimeoutCheck(unsigned long data);
extern int PROC_LOG_SHOW_proc(char *buf, char **start, off_t off, unsigned long count, int *eof, void *data);
extern int PROC_log_admin_proc(char *buf, char **start, off_t off, unsigned long count, int *eof, void *data);
extern int PROC_access_time_proc(char *buf, char **start, off_t off, unsigned long count, int *eof, void *data);
extern void set_access_time(char *buf_in);
