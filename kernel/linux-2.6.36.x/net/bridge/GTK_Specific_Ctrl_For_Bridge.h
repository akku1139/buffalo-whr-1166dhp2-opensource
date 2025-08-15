#ifndef		_GTK_Specific_Ctrl_For_Bridge_

#define	_GTK_Specific_Ctrl_For_Bridge_

#include	<linux/proc_fs.h>

// Gemtek +++ 20111212 --- for blocking Buffalo Airstation tool for "Access" page
//	11,10,01,00 => 1 means access, 0 means deny (lan bit:wlan bit)
int		lan_wlan_ac_flag = 3;

unsigned char br_iso_mac[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00}; // MAC address

int is_br_mode = 0; // bridge mode:1 router mode: 0

static int		lan_wlan_ac_entry_write ( struct file *file , const char *buf , unsigned long count , void *data )
{
	unsigned int			val = 0;

	if ( 1 != sscanf ( buf , "%d" , &val ) )
		return	-1;

	if ( 3 == val ) {
		lan_wlan_ac_flag = 3;
	} else if ( 2 == val ) {
		lan_wlan_ac_flag = 2;
	} else if ( 1 == val ) {
		lan_wlan_ac_flag = 1;
	} else if ( 0 == val ) {
		lan_wlan_ac_flag = 0;
	} else {
		printk ( "Input invalid value !\n" );
	}

	return	1;
}

static int		lan_wlan_ac_entry_read ( char *page , char **start , off_t off , int count , int *eof , void *data )
{
	return	sprintf ( page , "%d\n" , lan_wlan_ac_flag );
}

void		Init_Lan_Wlan_Access_Ctrl ( void )
{
	struct proc_dir_entry		*lan_wlan_ac_entry = NULL;

	lan_wlan_ac_entry = create_proc_entry ( "lan_wlan_access_controller" , 0644 , NULL );
	if ( !lan_wlan_ac_entry ) {
		printk ( "\nLAN WLAN Access Controller create fail !\n" );
	} else {
		lan_wlan_ac_entry->write_proc = lan_wlan_ac_entry_write;
		lan_wlan_ac_entry->read_proc = lan_wlan_ac_entry_read;
	}
	return;
}

static int		br_iso_mac_entry_write ( struct file *file , const char *buf , unsigned long count , void *data )
{
	
	if ( 1 != sscanf ( buf , "%2X:%2X:%2X:%2X:%2X:%2X" , br_iso_mac, br_iso_mac+1, br_iso_mac+2, br_iso_mac+3, br_iso_mac+4, br_iso_mac+5) )
		return	-1;

	return	1;
}

static int		br_iso_mac_entry_read ( char *page , char **start , off_t off , int count , int *eof , void *data )
{
	return	sprintf ( page , "%02X:%02X:%02X:%02X:%02X:%02X\n" , br_iso_mac[0], br_iso_mac[1], br_iso_mac[2], br_iso_mac[3], br_iso_mac[4], br_iso_mac[5] );
}

static int		is_br_mode_entry_write ( struct file *file , const char *buf , unsigned long count , void *data )
{
	unsigned int val = 0;

	if ( 1 != sscanf ( buf , "%d" , &val ) )
		return	-1;

	if ( 0 == val ) 
	{
		is_br_mode = 0;
	} 
	else
	{
		is_br_mode = 1;
	}

	return 1;
}

static int		is_br_mode_entry_read ( char *page , char **start , off_t off , int count , int *eof , void *data )
{
	return	sprintf ( page , "%d\n" , is_br_mode );
}

void		Init_Br_Isolation_MAC ( void )
{
	struct proc_dir_entry		*br_iso_mac_entry = NULL;
	struct proc_dir_entry		*is_br_mode_entry = NULL;

	br_iso_mac_entry = create_proc_entry ( "br_isolation_mac" , 0644 , NULL );
	if ( !br_iso_mac_entry ) {
		printk ( "\nBr Isolation MAC create fail !\n" );
	} else {
		br_iso_mac_entry->write_proc = br_iso_mac_entry_write;
		br_iso_mac_entry->read_proc = br_iso_mac_entry_read;
	}
	
	is_br_mode_entry = create_proc_entry ( "is_br_mode" , 0644 , NULL );
	if ( !is_br_mode_entry ) {
		printk ( "\nIs Br Mode create fail !\n" );
	} else {
		is_br_mode_entry->write_proc = is_br_mode_entry_write;
		is_br_mode_entry->read_proc = is_br_mode_entry_read;
	}
	
	return;
}

#endif		/* end of _GTK_Specific_Ctrl_For_Bridge_ */