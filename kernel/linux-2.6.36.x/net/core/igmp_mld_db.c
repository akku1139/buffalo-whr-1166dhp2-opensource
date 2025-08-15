/***************************************************************
**Gemtek +++ 20081124 ---
**IGMP Snooping(IPv4) function & MLD Snooping(IPv6) function
**Small-database-related functions
**
****************************************************************/

#include <linux/spinlock.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netdevice.h>
#include <linux/string.h>

#include <linux/ip.h>
#include <linux/ipv6.h>

#include	"igmp_mld_snoop.h"

#define		GTK_IGMPMLDTblSize			15 // Number of groups
#define		GTK_IGMPMLDMACMax			8  // Number of members of each group
#define		GTK_IGMPMulticastTblSize	32

#define		ETH_ADDR_LEN				6

#define		LANIFNAME		"br0"
#define		WLANIFNAME1_2G		"ra0"
#define		WLANIFNAME2_2G		"ra1"
#define		WLANIFNAME1_5G		"rai0"
#define		WLANIFNAME2_5G		"rai1"

#define	_WAN_if_name_			"vlan0002"

int igmp_snoop_enabled = 0;
int mld_snoop_enabled = 0;
int snoop_mac_enabled = 0;
unsigned long MldAgingTime = 300 * HZ;

struct GTK_MulticastMACEntry {
	unsigned char MAC[ETH_ADDR_LEN];
	int multiFlag;	//0: do multicast 1: do unicast
	int occ; // 0 if empty
}	GTK_MulticastMACTbl[GTK_IGMPMulticastTblSize];

struct GTK_MACEntry {
	unsigned char MAC[ETH_ADDR_LEN];
	unsigned long lastTime;
	int devIF;	//Lan: 1, 2.4G: 2, 5G: 5
	int Member_multiFlag;	//0: do multicast 1: do unicast
	int occ; // 0 if empty
};

struct GTK_IGMPMLDEntry {
	spinlock_t			Flag;
	unsigned char		GroupId[ETH_ADDR_LEN];
	struct GTK_MACEntry GroupMember[GTK_IGMPMLDMACMax];
	int occ; // if no member, occ = 0
	int Group_multiFlag;	//0: do multicast 1: do unicast
}	GTK_IGMPMLDTbl[GTK_IGMPMLDTblSize];

void InitGTK_MulticastMACTbl( void )
{
	int	i = 0, j = 0;
	for ( i = 0 ; i < GTK_IGMPMulticastTblSize ; i++ ) 
	{
		memset ( GTK_MulticastMACTbl[i].MAC , '\0' , ETH_ADDR_LEN );
		GTK_MulticastMACTbl[i].multiFlag = 0;
		GTK_MulticastMACTbl[i].occ = 0;
	}
}

void InitGTK_IGMPMLDTbl( void )
{
	int	i = 0, j = 0;

	for ( i = 0 ; i < GTK_IGMPMLDTblSize ; i++ ) 
	{
		if ( !spin_is_locked( &(GTK_IGMPMLDTbl[i].Flag) ) ) 
		{
			spin_lock ( &(GTK_IGMPMLDTbl[i].Flag) );
			memset ( GTK_IGMPMLDTbl[i].GroupId , '\0' , ETH_ADDR_LEN );
			for ( j = 0 ; j < GTK_IGMPMLDMACMax ; j++ ) 
			{
				memset ( GTK_IGMPMLDTbl[i].GroupMember[j].MAC , '\0' , ETH_ADDR_LEN );
				GTK_IGMPMLDTbl[i].GroupMember[j].occ = 0;
				GTK_IGMPMLDTbl[i].GroupMember[j].lastTime = 0;
				GTK_IGMPMLDTbl[i].GroupMember[j].devIF = 0;
				GTK_IGMPMLDTbl[i].GroupMember[j].Member_multiFlag = 1;
			}
			GTK_IGMPMLDTbl[i].occ = 0;
			GTK_IGMPMLDTbl[i].Group_multiFlag = 1;
			spin_unlock( &(GTK_IGMPMLDTbl[i].Flag) );
		} 
		else 
		{
			printk ( "%s:Item #%d has been locked\n" , __FUNCTION__ , i );
		}
	}
}

int checkIF2Multicast(int search)
{
	int i, multi_flag = 0;
	struct GTK_MACEntry *pCurrent;
	
	pCurrent = GTK_IGMPMLDTbl[search].GroupMember;

	for(i = 0; i < GTK_IGMPMLDMACMax; i++)
	{
		//tmp1 = GTK_IGMPMLDTbl[i].GroupId;
		if( (*(pCurrent + i)).occ == 1 )
		{
			//if((*(pCurrent + i)).Member_multiFlag == 0)
			//{
				if((*(pCurrent + i)).devIF == 1)
					multi_flag = (multi_flag | SNOOPING_MULTICAST_LAN);
				if((*(pCurrent + i)).devIF == 2)
					multi_flag = (multi_flag | SNOOPING_MULTICAST_2G);
				if((*(pCurrent + i)).devIF == 5)
					multi_flag = (multi_flag | SNOOPING_MULTICAST_5G);
			//}				
		}
		else // member list is continuously occupied
			break;
	}	
	return multi_flag;
}

void checkMldAgingTime(void)
{
	int i, j, rcount=0;
	unsigned long Now = (unsigned long)jiffies;
	unsigned char *tmp1, *tmp2;
	
	for(i = 0; i < GTK_IGMPMLDTblSize; i++)
	{
		if( GTK_IGMPMLDTbl[i].occ == 1 )
		{
			tmp1 = GTK_IGMPMLDTbl[i].GroupId;
			for(j = 0; j < GTK_IGMPMLDMACMax; j++)
			{
				if( GTK_IGMPMLDTbl[i].GroupMember[j].occ == 1 )
				{			
					tmp2 = GTK_IGMPMLDTbl[i].GroupMember[j].MAC;
					if( (Now - GTK_IGMPMLDTbl[i].GroupMember[j].lastTime) > MldAgingTime )
					{
						printk("AgingTime out: remove Member->index [%d]: %02X-%02X-%02X-%02X-%02X-%02X, devIF: %d\n", j, tmp2[0], tmp2[1], tmp2[2], tmp2[3], tmp2[4], tmp2[5], GTK_IGMPMLDTbl[i].GroupMember[j].devIF);
						removeMember(i, j);
						rcount = rearrangeMember(i, j);
			
						if(rcount == 0)
						{
							printk("Group empty remove group index [%d]: %02X-%02X-%02X-%02X-%02X-%02X\n", i, tmp1[0], tmp1[1], tmp1[2], tmp1[3], tmp1[4], tmp1[5]);
							removeGroup(i);
						}						
					}
				}
				else
				{
					if( j == 0)
					{
						rcount = rearrangeMember(i, j);
			
						if(rcount == 0)
						{
							removeGroup(i);
						}
						
					}
					break;
				}
			}
		}
	}

}

void updateMldAgingTime(int search)
{
	int i, multi_flag=0;
	unsigned char *tmp1, *tmp2;
	unsigned long Now = (unsigned long)jiffies;
	struct GTK_MACEntry *pCurrent;
	
	pCurrent = GTK_IGMPMLDTbl[search].GroupMember;

	for(i = 0; i < GTK_IGMPMLDMACMax; i++)
	{
		tmp1 = GTK_IGMPMLDTbl[i].GroupId;
		if( (*(pCurrent + i)).occ == 1 )
		{
			(*(pCurrent + i)).lastTime = Now;
			if((*(pCurrent + i)).Member_multiFlag == 0)
				multi_flag = 1;					
		}
		else // member list is continuously occupied
			break;
	}
	
	if ( !spin_is_locked( &(GTK_IGMPMLDTbl[search].Flag) ) ) 
	{
		spin_lock ( &(GTK_IGMPMLDTbl[search].Flag) );
		if( multi_flag == 1 )
			GTK_IGMPMLDTbl[search].Group_multiFlag = 0;
		else
			GTK_IGMPMLDTbl[search].Group_multiFlag = 1;
		spin_unlock( &(GTK_IGMPMLDTbl[search].Flag) );
	}
	
}

void updateMacM2UFlag(char *mac, int M2U_flag)
{
	int i, j;
	//unsigned char *tmp1, *tmp2;
	printk("=== updateMacM2UFlag ===\n");
	printk("=== update [%02X-%02X-%02X-%02X-%02X-%02X] flag: %d ===\n", (unsigned char)mac[0], (unsigned char)mac[1], (unsigned char)mac[2], (unsigned char)mac[3], (unsigned char)mac[4], (unsigned char)mac[5], M2U_flag);
	for(i = 0; i < GTK_IGMPMLDTblSize; i++)
	{
		if( GTK_IGMPMLDTbl[i].occ == 1 )
		{
			//tmp1 = GTK_IGMPMLDTbl[i].GroupId;
			for(j = 0; j < GTK_IGMPMLDMACMax; j++)
			{
				if( GTK_IGMPMLDTbl[i].GroupMember[j].occ == 1 )
				{	
					//tmp2 = GTK_IGMPMLDTbl[i].GroupMember[j].MAC;
					if( !memcmp(mac, GTK_IGMPMLDTbl[i].GroupMember[j].MAC, ETH_ADDR_LEN) )
					{
						GTK_IGMPMLDTbl[i].GroupMember[j].Member_multiFlag = M2U_flag;
						
						if( GTK_IGMPMLDTbl[i].GroupMember[j].Member_multiFlag == 1 )
						{
							if ( !spin_is_locked ( &(GTK_IGMPMLDTbl[i].Flag) ) ) 
							{
								spin_lock ( &(GTK_IGMPMLDTbl[i].Flag) );								
								GTK_IGMPMLDTbl[i].Group_multiFlag = 1;
								spin_unlock ( &(GTK_IGMPMLDTbl[i].Flag) );
							}
						}
						else
						{			
							if ( !spin_is_locked ( &(GTK_IGMPMLDTbl[i].Flag) ) ) 
							{
								spin_lock ( &(GTK_IGMPMLDTbl[i].Flag) );								
								GTK_IGMPMLDTbl[i].Group_multiFlag = 0;
								spin_unlock ( &(GTK_IGMPMLDTbl[i].Flag) );
							}							
						}
					}
				}
			}
		}
	}
}

void showMulticastTable()
{
	int i = 0;
	unsigned char *tmp;
	printk("\nshowMulticastTable: now showing all the data in Multicast Table...\n");
	printk("***Begin******************************************************\n");
	for(i = 0; i < GTK_IGMPMulticastTblSize; i++)
	{
		tmp = GTK_MulticastMACTbl[i].MAC;
		printk("[%02d]: %02X-%02X-%02X-%02X-%02X-%02X, Multicast: %d, occ[%d]\n", i, tmp[0], tmp[1], tmp[2], tmp[3], tmp[4], tmp[5], GTK_MulticastMACTbl[i].multiFlag, GTK_MulticastMACTbl[i].occ);
	}
	printk("*** End ******************************************************\n");
}

void	showIGMPMLDtable( void )
{
	int i, j, z = 0;
	unsigned char *tmp1, *tmp2;
	unsigned long Now = (unsigned long)jiffies;
	printk("\nshowIGMPMLDtable: now showing all the data in database...\n");
	printk("***Begin******************************************************\n");
	printk("==== MldAgingTime: %u,  Now: %u ====\n", MldAgingTime, Now);
	
	for(i = 0; i < GTK_IGMPMLDTblSize; i++)
	{
		if( GTK_IGMPMLDTbl[i].occ == 1 )
		{
			z++;
			tmp1 = GTK_IGMPMLDTbl[i].GroupId;
			printk("Group index %d: %02X-%02X-%02X-%02X-%02X-%02X , MultiFlag: %d\n", i, tmp1[0], tmp1[1], tmp1[2], tmp1[3], tmp1[4], tmp1[5], GTK_IGMPMLDTbl[i].Group_multiFlag);
			for(j = 0; j < GTK_IGMPMLDMACMax; j++)
			{
				if( GTK_IGMPMLDTbl[i].GroupMember[j].occ == 1 )
				{
					tmp2 = GTK_IGMPMLDTbl[i].GroupMember[j].MAC;
					printk("->Member index %d: %02X-%02X-%02X-%02X-%02X-%02X, lastTime: %u, devIF: %d, MultiFlag: %d\n",
						j, tmp2[0], tmp2[1], tmp2[2], tmp2[3], tmp2[4], tmp2[5], GTK_IGMPMLDTbl[i].GroupMember[j].lastTime, GTK_IGMPMLDTbl[i].GroupMember[j].devIF, GTK_IGMPMLDTbl[i].GroupMember[j].Member_multiFlag);
				}
				else
					break;
			}
		}
	}
	if(z == 0)
		printk("showIGMPMLDtable: database is totally empty...\n");
	printk("***End********************************************************\n\n");	
}

// return existing Group index or (-1 & insertPoint)
int isGroupexist(char *GroupId, int* insertPoint)
{
	int i;
	
	for(i=0; i < GTK_IGMPMLDTblSize; i++)
	{
		if(GTK_IGMPMLDTbl[i].occ == 0)
		{
			if(*insertPoint == -1)
				*insertPoint = i;
			continue;
		}
		if(!memcmp(GroupId, GTK_IGMPMLDTbl[i].GroupId, ETH_ADDR_LEN))
		{
			return i;
		}
	}
	return -1;
}

int isMemberexist(int search, char *SrcMAC, int* count, int devIF) 
{
	struct GTK_MACEntry *pCurrent;
	int i;
	
	pCurrent = GTK_IGMPMLDTbl[search].GroupMember;
	
	for(i = 0; i < GTK_IGMPMLDMACMax; i++)
	{
		if((*(pCurrent + i)).occ == 0) // no more occupied slot
		{
			return -1;
		}
		
		(*count) = (*count) + 1; // count number of occupied slots (used when return -1)
		
		if(memcmp((*(pCurrent + i)).MAC, SrcMAC, ETH_ADDR_LEN) == 0)
		{
			(*(pCurrent + i)).lastTime = (unsigned long)jiffies;
			(*(pCurrent + i)).devIF = devIF;
			return i;
		}  
	}
	return -1;
}

int joinAction(char* GroupId, char* SrcMAC, int devIF)
{
	int insertPoint = -1, count = 0;
	int search;
	unsigned char Filter1[ ETH_ADDR_LEN ] = { 0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa };
	unsigned char Filter2[ 3 ] = { 0x33, 0x33, 0xff };
	
	/* This group is belong to the local UPnP, we don't want it to do packet clone. */
	if(!memcmp( Filter1, GroupId, ETH_ADDR_LEN ))
	{
		printk("joinAction: multicast for local UPnP, do nothing...\n");
		return	0;
	}
	else if(!memcmp( Filter2, GroupId, 3 ))
	{
		printk("joinAction: IPv6 solicited-node multicast address detected, do nothing...\n");
		return	0;
	}
	
	search = isGroupexist(GroupId, &insertPoint);
	
	if(search == -1 && insertPoint == -1)
	{
		printk("joinAction: GroupId not found, database is full...\n");
	}
	else if(search == -1 && insertPoint != -1)
	{
		printk("joinAction: GroupId not found, insert point is %d...\n", insertPoint);
		insertGroup(GroupId, SrcMAC, insertPoint, devIF);
	}
	else if(search != -1)
	{
		printk("joinAction: GroupId found, index is %d...\n", search);
		if( isMemberexist(search, SrcMAC, &count, devIF) == -1 )
		{
			if(count == GTK_IGMPMLDMACMax)
			{
				printk("joinAction: no space for this insertion...\n");
			}
			else
				insertMember(GroupId, SrcMAC, search, devIF);
		}
		else
		{
			printk("joinAction: renew lastTime...\n");
			updateMldAgingTime(search);
			printk("joinAction: Member found...\n");	
		}
	}
	showIGMPMLDtable();
	return 0;
}

// return current number of member after the rearrangement
// this function makes sure that the member list is continuously occupied without any gaps
// so that we can improve efficiency of database actions
int rearrangeMember(int search, int msearch)
{
	int i;
	struct GTK_MACEntry *pCurrent;
	
	pCurrent = GTK_IGMPMLDTbl[search].GroupMember;

	if(msearch == GTK_IGMPMLDMACMax - 1) // special case, no need to shift
		return (GTK_IGMPMLDMACMax - 1);

	for(i = (msearch + 1) ; i < GTK_IGMPMLDMACMax ; i++)
	{
		if( (*(pCurrent + i)).occ == 0 )
			return (i - 1);
		else // need to shift it:  [x]<-[x+1] & clean [x+1]
		{
			if ( !spin_is_locked( &(GTK_IGMPMLDTbl[search].Flag) ) ) 
			{
				spin_lock ( &(GTK_IGMPMLDTbl[search].Flag) );
				
				memcpy( (*(pCurrent + i - 1)).MAC, (*(pCurrent + i)).MAC, ETH_ADDR_LEN );
				(*(pCurrent + i - 1)).lastTime = (*(pCurrent + i)).lastTime;
				(*(pCurrent + i - 1)).devIF = (*(pCurrent + i)).devIF;
				(*(pCurrent + i - 1)).Member_multiFlag = (*(pCurrent + i)).Member_multiFlag;
				(*(pCurrent + i - 1)).occ = 1;
			
				memset ( (*(pCurrent + i)).MAC , '\0' , ETH_ADDR_LEN );
				(*(pCurrent + i)).occ = 0;
				(*(pCurrent + i)).lastTime = 0;
				(*(pCurrent + i)).devIF = 0;
				(*(pCurrent + i)).Member_multiFlag = 1;
								
				spin_unlock( &(GTK_IGMPMLDTbl[search].Flag) );
				
				if(i == (GTK_IGMPMLDMACMax - 1)) // when the data is full originally
				{
					return (GTK_IGMPMLDMACMax - 1);
				}
			} 
			else 
			{
				i--;
				printk ( "%s:Item #%d has been locked\n" , __FUNCTION__ , search );
			}
		}
	}
	
}

int leaveAction(char* GroupId, char* SrcMAC, int devIF)
{
	int insertPoint = -1, count = 0, rcount = 0;
	int search;
	int msearch;
	
	search = isGroupexist(GroupId, &insertPoint);
	
	if(search != -1)
	{
		printk("leaveAction: GroupId found, index is %d...\n", search);
		msearch = isMemberexist(search, SrcMAC, &count, devIF);
		if(msearch == -1)
			printk("leaveAction: Member not found...\n");
		else
		{
			removeMember(search, msearch);
			rcount = rearrangeMember(search, msearch);
			
			if(rcount == 0)
			{
				removeGroup(search);
			}
		}
	}
	else
	{
		printk("leaveAction: GroupId not found...\n");
	}
	showIGMPMLDtable();
	return 0;
}

int insertGroup(char* GroupId, char* SrcMAC, int insertPoint, int devIF)
{
	unsigned long Now;
	Now = (unsigned long)jiffies;
	int idx = 0;
	idx = isMACexist(SrcMAC);
	if ( !spin_is_locked ( &(GTK_IGMPMLDTbl[insertPoint].Flag) ) ) 
	{
		spin_lock ( &(GTK_IGMPMLDTbl[insertPoint].Flag) );
		memcpy ( GTK_IGMPMLDTbl[insertPoint].GroupId , GroupId , ETH_ADDR_LEN );
		memcpy ( GTK_IGMPMLDTbl[insertPoint].GroupMember[0].MAC, SrcMAC , ETH_ADDR_LEN );
		GTK_IGMPMLDTbl[insertPoint].GroupMember[0].occ = 1;
		GTK_IGMPMLDTbl[insertPoint].GroupMember[0].lastTime = Now;
		GTK_IGMPMLDTbl[insertPoint].GroupMember[0].devIF = devIF;
		if( idx != -1 )
		{					
			GTK_IGMPMLDTbl[insertPoint].GroupMember[0].Member_multiFlag = GTK_MulticastMACTbl[idx].multiFlag;
			updateMacM2UFlag(SrcMAC, GTK_MulticastMACTbl[idx].multiFlag);
			GTK_IGMPMLDTbl[insertPoint].Group_multiFlag = GTK_MulticastMACTbl[idx].multiFlag;
		}
		else
		{
			GTK_IGMPMLDTbl[insertPoint].GroupMember[0].Member_multiFlag = 1;
			GTK_IGMPMLDTbl[insertPoint].Group_multiFlag = 1;
		}
		
		GTK_IGMPMLDTbl[insertPoint].occ = 1;		
		spin_unlock ( &(GTK_IGMPMLDTbl[insertPoint].Flag) );
	} 
	else 
	{
		printk ( "%s:Item #%d has been locked\n" , __FUNCTION__ , insertPoint );
	}
	return 0;
}

int insertMember(char* GroupId, char* SrcMAC, int search, int devIF)
{
	struct GTK_MACEntry *pCurrent;
	int i,idx = 0;
	unsigned long Now = (unsigned long)jiffies;
	pCurrent = GTK_IGMPMLDTbl[search].GroupMember;
	idx = isMACexist(SrcMAC);
	
	for(i = 0; i < GTK_IGMPMLDMACMax; i++)
	{
		if ((*(pCurrent + i)).occ == 0)
		{
			if ( !spin_is_locked ( &(GTK_IGMPMLDTbl[search].Flag) ) ) 
			{
				spin_lock ( &(GTK_IGMPMLDTbl[search].Flag) );
				memcpy ( (*(pCurrent + i)).MAC, SrcMAC , ETH_ADDR_LEN );
				(*(pCurrent + i)).occ = 1;
				(*(pCurrent + i)).lastTime = Now;
				(*(pCurrent + i)).devIF = devIF;				
				if( idx != -1 )
				{					
					(*(pCurrent + i)).Member_multiFlag = GTK_MulticastMACTbl[idx].multiFlag;
					updateMacM2UFlag(SrcMAC, GTK_MulticastMACTbl[idx].multiFlag);
				}
				else
				{
					(*(pCurrent + i)).Member_multiFlag = 1;
				}
				spin_unlock ( &(GTK_IGMPMLDTbl[search].Flag) );
				break;
			} 
			else
			{
				printk ( "%s:Item #%d has been locked\n" , __FUNCTION__ , search );
			}	
		}
	}	
	return 0;
}

int removeMember(int search, int msearch)
{
	struct GTK_MACEntry *pCurrent;
	
	pCurrent = GTK_IGMPMLDTbl[search].GroupMember;
	
	//removeMAC((*(pCurrent + msearch)).MAC);
	
	if ( !spin_is_locked ( &(GTK_IGMPMLDTbl[search].Flag) ) ) 
	{
		spin_lock ( &(GTK_IGMPMLDTbl[search].Flag) );
		memset ( (*(pCurrent + msearch)).MAC , '\0' , ETH_ADDR_LEN );
		(*(pCurrent + msearch)).occ = 0;
		(*(pCurrent + msearch)).lastTime = 0;
		(*(pCurrent + msearch)).devIF = 0;
		spin_unlock ( &(GTK_IGMPMLDTbl[search].Flag) );
	} 
	else 
	{
		printk ( "%s:Item #%d has been locked\n" , __FUNCTION__ , search );
	}	
	
	return 0;
}

int removeGroup(int search)
{
	
	if ( !spin_is_locked ( &(GTK_IGMPMLDTbl[search].Flag) ) ) 
	{
		spin_lock ( &(GTK_IGMPMLDTbl[search].Flag) );
		GTK_IGMPMLDTbl[search].occ = 0;
		memset ( GTK_IGMPMLDTbl[search].GroupId , '\0' , ETH_ADDR_LEN );
		printk("removeGroup: group index %d removed...\n", search);
		spin_unlock ( &(GTK_IGMPMLDTbl[search].Flag) );
	} 
	else 
	{
		printk ( "%s:Item #%d has been locked\n" , __FUNCTION__ , search );
	}	

	return 0;
}

int isMACexist(char *mac)
{
	int i;
	
	for(i=0; i < GTK_IGMPMulticastTblSize; i++)
	{
		if(GTK_MulticastMACTbl[i].occ == 1)
		{
			if( !memcmp(GTK_MulticastMACTbl[i].MAC, mac, ETH_ADDR_LEN) )
				return i;
		}		
	}
	return -1;
}

int insertMAC(char* SrcMAC, int multicast_flag)
{
	int i, idx=0;
	idx = isMACexist(SrcMAC);
	if( idx == -1 )
	{
		for(i = 0; i < GTK_IGMPMulticastTblSize; i++)
		{
			if (GTK_MulticastMACTbl[i].occ == 0)
			{
				GTK_MulticastMACTbl[i].occ = 1;			
				memcpy ( GTK_MulticastMACTbl[i].MAC , SrcMAC , ETH_ADDR_LEN );
				GTK_MulticastMACTbl[i].multiFlag = multicast_flag;
				return 1;
			}
		}
		if( i == GTK_IGMPMulticastTblSize )
			printk("insertMAC: GTK_IGMPMulticast Table is full...\n");
	}
	else
	{
		printk("%02X-%02X-%02X-%02X-%02X-%02X is already in table\n", (unsigned char)SrcMAC[0], (unsigned char)SrcMAC[1], (unsigned char)SrcMAC[2], (unsigned char)SrcMAC[3], (unsigned char)SrcMAC[4], (unsigned char)SrcMAC[5]);
		GTK_MulticastMACTbl[idx].multiFlag = multicast_flag;
		return 2;
	}
	
	return 0;
}

int removeMAC(char* SrcMAC)
{
	int i,j;
	unsigned char * tmp;
	printk("removeMAC %02X-%02X-%02X-%02X-%02X-%02X\n", (unsigned char)SrcMAC[0], (unsigned char)SrcMAC[1], (unsigned char)SrcMAC[2], (unsigned char)SrcMAC[3], (unsigned char)SrcMAC[4], (unsigned char)SrcMAC[5]);
	for(i = 0; i < GTK_IGMPMulticastTblSize; i++)
	{
		if (GTK_MulticastMACTbl[i].occ == 1 && ( !memcmp(GTK_MulticastMACTbl[i].MAC, SrcMAC, ETH_ADDR_LEN)) )
		{
			GTK_MulticastMACTbl[i].occ = 0;			
			memset ( GTK_MulticastMACTbl[i].MAC , '\0' , ETH_ADDR_LEN );
			GTK_MulticastMACTbl[i].multiFlag = 0;
			return 1;
		}
	}
	if(i == GTK_IGMPMulticastTblSize)
		printk("remove MAC is not found...\n");
		
	return 0;
}

int Multi2Unicast(struct sk_buff *skb, int search, int fromWAN)
{
	struct sk_buff *pskb;
	int i;
	struct GTK_MACEntry *pCurrent;
	
	unsigned char *pDstMacAddr = eth_hdr(skb)->h_dest;

	pCurrent = GTK_IGMPMLDTbl[search].GroupMember;
	
	for(i = 0; i < GTK_IGMPMLDMACMax; i++)
	{
		if( (*(pCurrent + i)).occ == 1 )
		{
			if(i == (GTK_IGMPMLDMACMax - 1))
				goto last;
			else if((*(pCurrent + i + 1)).occ == 0)
				goto last;
			else // not the last one
			{
				if((*(pCurrent + i)).devIF == 1 && fromWAN == 0) //Lan packet not parse to other wire lan
				{
					//kfree_skb(skb);
					//printk("=== drop packet not send to LAN2 ===\n");
					continue;
				}
				else
				{
					pskb = skb_clone(skb, GFP_ATOMIC);
					if(pskb == NULL)
					{
						printk("Multi2Unicast: failed to clone packet for index %d...\n", i);
						continue;
					}
					
					memcpy( eth_hdr(pskb)->h_dest, (*(pCurrent + i)).MAC, ETH_ADDR_LEN);
					pskb->pkt_type = PACKET_OUTGOING;
					pskb->dev = dev_get_by_name ( &init_net, LANIFNAME );
					skb_push( pskb, ETH_HLEN );
					dev_queue_xmit( pskb );					
					//printk("Multi2Unicast:  unicast cloned packet for index %d done...\n", i);
				}
			}
		}
		else // member list is continuously occupied
			break;
	}
	
	return 0;

last: // if there is only one packet, we just modify it without cloning actions
	if((*(pCurrent + i)).devIF == 1 && fromWAN == 0) //Lan packet not parse to other wire lan
	{
		kfree_skb(skb);
		//printk("=== drop packet not send to LAN1 ===\n");
		return 0;
	}
	else
	{
		memcpy( eth_hdr(skb)->h_dest, (*(pCurrent + i)).MAC, ETH_ADDR_LEN);
		skb->pkt_type = PACKET_OUTGOING;
		skb->dev = dev_get_by_name ( &init_net, LANIFNAME );
		skb_push( skb, ETH_HLEN );
		dev_queue_xmit( skb );
		return 0;
	}
}

static BOOLEAN isIgmpMacAddr(PUCHAR pMacAddr)
{
	if((pMacAddr[0] == 0x01)
		&& (pMacAddr[1] == 0x00)
		&& (pMacAddr[2] == 0x5e))
		return true;
	return false;
}

static BOOLEAN isIPv6ExceptionMacAddr(PUCHAR pMacAddr)
{
	// [33:33:00:00:00]:00~[33:33:00:00:00]:FF
	// [33:33:FF]:00:00:00~[33:33:FF]:FF:FF:FF
	
	if((pMacAddr[0] == 0x33)
		&& (pMacAddr[1] == 0x33)
		&& (pMacAddr[2] == 0x00)
		&& (pMacAddr[3] == 0x00)
		&& (pMacAddr[4] == 0x00))
		return true;
	else if((pMacAddr[0] == 0x33)
		&& (pMacAddr[1] == 0x33)
		&& (pMacAddr[2] == 0xff))
		return true;	
		
	return false;
}

static BOOLEAN isIPv4ExceptionMacAddr(PUCHAR pMacAddr)
{
	// 01:00:5E:00:00:01~01:00:5E:00:00:FF
	// SSDP: 239.255.255.250 => 01:00:5E:7F:FF:FA
	// ECHONET Lite: 224.0.23.0 => 01:00:5E:00:17:00
	
	if((pMacAddr[0] == 0x01)
		&& (pMacAddr[1] == 0x00)
		&& (pMacAddr[2] == 0x5e))
	{
		if( ((pMacAddr[3] == 0x00) && (pMacAddr[4] == 0x00) && (pMacAddr[5] != 0x00)) ||
			((pMacAddr[3] == 0x7f) && (pMacAddr[4] == 0xff) && (pMacAddr[5] == 0xfa)) ||
			((pMacAddr[3] == 0x00) && (pMacAddr[4] == 0x17) && (pMacAddr[5] == 0x00)) )
		{
		return true;
		}
	}
		
	return false;
}

int parseIgmpPkt(struct sk_buff *skb, int devIF) // 0 when failed
{
	PUCHAR pIpHeader, pIGMPHeader;
	UCHAR IgmpProtocol, IgmpPktType;
		
	PUCHAR pDstMacAddr = eth_hdr(skb)->h_dest;
	PUCHAR pSrcMacAddr = eth_hdr(skb)->h_source;
	UINT16 IpProtocol = ntohs(eth_hdr(skb)->h_proto);

	UINT16 numOfGroup;
	UCHAR GroupType;
	PUCHAR pGroup;
	UCHAR AuxDataLen;
	UINT16 numOfSources;
	PUCHAR pGroupIpAddr;
	UCHAR GroupMacAddr[6];
	PUCHAR pGroupMacAddr = (PUCHAR)&GroupMacAddr;
	int i, IpHeaderLen;

	if(!isIgmpMacAddr(pDstMacAddr))
	{
		return 0;
	}
	
	if(IpProtocol == ETH_P_IP)
	{
		pIpHeader = (PUCHAR)(ip_hdr(skb));
		
		if(pIpHeader == NULL)
			return 0;
		
		IgmpProtocol = (UCHAR)*(pIpHeader + 9);
		
		if(IgmpProtocol == IGMP_PROTOCOL_DESCRIPTOR)
		{
				//pIGMPHeader = (PUCHAR)(skb->h.igmph);
				IpHeaderLen = (*pIpHeader & 0x0f) * 4;
				pIGMPHeader = pIpHeader + IpHeaderLen;
				IgmpPktType = (UCHAR)*pIGMPHeader;
				//printk("IgmpPktType: %02x\n", IgmpPktType);

				switch(IgmpPktType)
				{
					case IGMP_V1_MEMBERSHIP_REPORT:
					case IGMP_V2_MEMBERSHIP_REPORT:
						pGroupIpAddr = (PUCHAR)(pIGMPHeader + 4);
						mcastIP2MAC(pGroupIpAddr, (PUCHAR *)&pGroupMacAddr, ETH_P_IP);
						joinAction(GroupMacAddr, pSrcMacAddr, devIF);
						break;
					case IGMP_LEAVE_GROUP:
						pGroupIpAddr = (PUCHAR)(pIGMPHeader + 4);
						mcastIP2MAC(pGroupIpAddr, (PUCHAR *)&pGroupMacAddr, ETH_P_IP);
						leaveAction(GroupMacAddr, pSrcMacAddr, devIF);
						break;					
					case IGMP_V3_MEMBERSHIP_REPORT:
						numOfGroup = ntohs(*((UINT16 *)(pIGMPHeader + 6)));
						pGroup = (PUCHAR)(pIGMPHeader + 8);
						for (i=0; i < numOfGroup; i++)
						{
							GroupType = (UCHAR)(*pGroup);
							AuxDataLen = (UCHAR)(*(pGroup + 1));
							numOfSources = ntohs(*((UINT16 *)(pGroup + 2)));
							pGroupIpAddr = (PUCHAR)(pGroup + 4);
							mcastIP2MAC(pGroupIpAddr, (PUCHAR *)&pGroupMacAddr, ETH_P_IP);
							//printk("IGMP Group=%02x:%02x:%02x:%02x:%02x:%02x\n",
							//	GroupMacAddr[0], GroupMacAddr[1], GroupMacAddr[2], GroupMacAddr[3], GroupMacAddr[4], GroupMacAddr[5]);

							do
							{
								if((GroupType == MODE_IS_EXCLUDE) 
									|| (GroupType == CHANGE_TO_EXCLUDE_MODE) 
									|| (GroupType == ALLOW_NEW_SOURCES))
								{
									//printk("parseIgmpPkt: multicast from %s...\n", skb->dev->name);
									joinAction(GroupMacAddr, pSrcMacAddr, devIF);
									break;
								}
								
								//2014/10/31 modify for igmp packet to join
								if((GroupType == MODE_IS_INCLUDE) 
									|| (GroupType == BLOCK_OLD_SOURCES)
									|| (GroupType == CHANGE_TO_INCLUDE_MODE) )
								{
									if(numOfSources == 0)
									{
										leaveAction(GroupMacAddr, pSrcMacAddr, devIF);
									}
									else
									{
										joinAction(GroupMacAddr, pSrcMacAddr, devIF);
									}
									break;									
								}								
							} while(false);
							pGroup += (8 + (numOfSources * 4) + AuxDataLen);
						}
						break;			
					default:
						printk("IGMP: unknown IgmpPktType...\n");
						break;
				}
				return 1;
		}
	}

	return 0;
}

static inline BOOLEAN isMldMacAddr(PUCHAR pMacAddr)
{
	return ((pMacAddr[0] == 0x33) && (pMacAddr[1] == 0x33)) ? true : false;
}

int parseMldPkt(struct sk_buff *skb, int devIF)
{
	PUCHAR pIpHeader;
	
	UINT8 MldType;
	PUCHAR pMldHeader;
	
	PUCHAR pGroupIpAddr;
	UCHAR GroupMacAddr[6];
	PUCHAR pGroupMacAddr = (PUCHAR)&GroupMacAddr;
	UINT16 numOfGroup;
	UCHAR GroupType;
	PUCHAR pGroup;
	UCHAR AuxDataLen;
	UINT16 numOfSources;
	int i;
	
	int result = 0;
	UINT16 IpProtocol = ntohs(eth_hdr(skb)->h_proto);
	PUCHAR pDstMacAddr = eth_hdr(skb)->h_dest;
	PUCHAR pSrcMacAddr = eth_hdr(skb)->h_source;

	if(!isMldMacAddr(pDstMacAddr))
	{
		return 0;
	}
	if(IpProtocol != ETH_P_IPV6)
	{
		return 0;
	}
	do
	{
		pIpHeader = (PUCHAR)(ipv6_hdr(skb));
		
		if(pIpHeader == NULL)
		{
			return 0;
		}
		PRT_IPV6_HDR pIpv6Hdr = (PRT_IPV6_HDR)(pIpHeader);
		UINT8 nextProtocol = pIpv6Hdr->nextHdr;
		UINT32 offset = IPV6_HDR_LEN;

		while(nextProtocol != IPV6_NEXT_HEADER_ICMPV6)
		{
			if(IPv6ExtHdrHandle((RT_IPV6_EXT_HDR *)(pIpHeader + offset), &nextProtocol, &offset) == false)
			{
				break;
			}
		}
		
		if(nextProtocol == IPV6_NEXT_HEADER_ICMPV6)
		{
			PRT_ICMPV6_HDR pICMPv6Hdr = (PRT_ICMPV6_HDR)(pIpHeader + offset);
			if (IsSupportedMldMsg(pICMPv6Hdr->type) == true)
			{
				MldType = pICMPv6Hdr->type;
				pMldHeader = (PUCHAR)pICMPv6Hdr;
				
				switch(MldType)
				{
					case MLD_V1_LISTENER_REPORT:
						// skip Type(1 Byte), code(1 Byte), checksum(2 Bytes), Maximum Rsp Delay(2 Bytes), Reserve(2 Bytes).
						pGroupIpAddr = (PUCHAR)(pMldHeader + 8);
						mcastIP2MAC(pGroupIpAddr, (PUCHAR *)&pGroupMacAddr, ETH_P_IPV6);
						joinAction(GroupMacAddr, pSrcMacAddr, devIF);
						break;

					case MLD_V1_LISTENER_DONE:
						// skip Type(1 Byte), code(1 Byte), checksum(2 Bytes), Maximum Rsp Delay(2 Bytes), Reserve(2 Bytes).
						pGroupIpAddr = (PUCHAR)(pMldHeader + 8);
						mcastIP2MAC(pGroupIpAddr, (PUCHAR *)&pGroupMacAddr, ETH_P_IPV6);
						leaveAction(GroupMacAddr, pSrcMacAddr, devIF);
						break;

					case MLD_V2_LISTERNER_REPORT: // IGMP version 3 membership report.
						numOfGroup = ntohs(*((UINT16 *)(pMldHeader + 6)));
						pGroup = (PUCHAR)(pMldHeader + 8);
						for (i=0; i < numOfGroup; i++)
						{
							GroupType = (UCHAR)(*pGroup);
							AuxDataLen = (UCHAR)(*(pGroup + 1));
							numOfSources = ntohs(*((UINT16 *)(pGroup + 2)));
							pGroupIpAddr = (PUCHAR)(pGroup + 4);
							mcastIP2MAC(pGroupIpAddr, (PUCHAR *)&pGroupMacAddr, ETH_P_IPV6);
							
							do
							{
								if((GroupType == MODE_IS_EXCLUDE) 
									|| (GroupType == CHANGE_TO_EXCLUDE_MODE) 
									|| (GroupType == ALLOW_NEW_SOURCES))
								{
									joinAction(GroupMacAddr, pSrcMacAddr, devIF);
									break;
								}
								
								//2014/10/31 modify for mld packet to join
								if((GroupType == MODE_IS_INCLUDE) 
									|| (GroupType == BLOCK_OLD_SOURCES)
									|| (GroupType == CHANGE_TO_INCLUDE_MODE))
								{
									if(numOfSources == 0)
									{										
										leaveAction(GroupMacAddr, pSrcMacAddr, devIF);
									}
									else
									{
										joinAction(GroupMacAddr, pSrcMacAddr, devIF);
									}
									break;
								}
								
							} while(false);
							// skip 4 Bytes (Record Type, Aux Data Len, Number of Sources) + a IPv6 address.
							pGroup += (4 + IPV6_ADDR_LEN + (numOfSources * 16) + AuxDataLen);
						}
						break;

					default:
						break;
				}
				
				result = 1;
			}
			
		}
	}while(false);

	return result;
}

void IGMPMLD_LAN_Processor(struct sk_buff *skb, int devIF)
{
	int result,search,insertPoint=0;
	unsigned long Now = (unsigned long)jiffies;
	PUCHAR pDstMacAddr = eth_hdr(skb)->h_dest;
	
	search = isGroupexist(pDstMacAddr, &insertPoint);
	
	// please refer to igmp_mld_switch(): here at least one snooping is enabled
	if (igmp_snoop_enabled == 1)
	{
		if ( (result = parseIgmpPkt(skb, devIF)) == 0 && mld_snoop_enabled == 1 )
		{
			checkMldAgingTime();
			if(search != -1)
				updateMldAgingTime(search);
		
			result = parseMldPkt(skb, devIF);
		}
	}
	else if (mld_snoop_enabled == 1)
	{
		checkMldAgingTime();
		if(search != -1)
			updateMldAgingTime(search);

		result = parseMldPkt(skb, devIF);
	}
	//printk("parseMldPkt=[%d]\n", result);	
}

static inline void mcastIP2MAC(PUCHAR pIpAddr, PUCHAR *ppMacAddr, UINT16 ProtoType)
{
	if (pIpAddr == NULL)
		return;

	if (ppMacAddr == NULL || *ppMacAddr == NULL)
		return;

	switch (ProtoType)
	{
		case ETH_P_IPV6:
			*(*ppMacAddr) = 0x33;
			*(*ppMacAddr + 1) = 0x33;
			*(*ppMacAddr + 2) = pIpAddr[12];
			*(*ppMacAddr + 3) = pIpAddr[13];
			*(*ppMacAddr + 4) = pIpAddr[14];
			*(*ppMacAddr + 5) = pIpAddr[15];
			break;

		case ETH_P_IP:
		default:
			*(*ppMacAddr) = 0x01;
			*(*ppMacAddr + 1) = 0x00;
			*(*ppMacAddr + 2) = 0x5e;
			*(*ppMacAddr + 3) = pIpAddr[1] & 0x7f; // RL uses this, and it's not a problem
			*(*ppMacAddr + 4) = pIpAddr[2];
			*(*ppMacAddr + 5) = pIpAddr[3];
			break;
	}

	return;
}

static inline BOOLEAN IPv6ExtHdrHandle(RT_IPV6_EXT_HDR	*pExtHdr, UCHAR	*pProto, UINT32 *pOffset)
{
	UCHAR nextProto = 0xff;
	UINT32 extLen = 0;
	BOOLEAN status = true;

	//printk("%s(): parsing the Extension Header with Protocol(0x%x):\n", __FUNCTION__, *pProto);
	switch (*pProto)
	{
		case IPV6_NEXT_HEADER_HOP_BY_HOP:
			// IPv6ExtHopByHopHandle();
			nextProto = pExtHdr->nextProto;
			extLen = (pExtHdr->extHdrLen + 1) * 8;
			break;
			
		case IPV6_NEXT_HEADER_DESTINATION:
			// IPv6ExtDestHandle();
			nextProto = pExtHdr->nextProto;
			extLen = (pExtHdr->extHdrLen + 1) * 8;
			break;
			
		case IPV6_NEXT_HEADER_ROUTING:
			// IPv6ExtRoutingHandle();
			nextProto = pExtHdr->nextProto;
			extLen = (pExtHdr->extHdrLen + 1) * 8;
			break;
			
		case IPV6_NEXT_HEADER_FRAGMENT:
			// IPv6ExtFragmentHandle();
			nextProto = pExtHdr->nextProto;
			extLen = 8; // The Fragment header length is fixed to 8 bytes.
			break;
			
		case IPV6_NEXT_HEADER_AUTHENTICATION:
		//   IPV6_NEXT_HEADER_ENCAPSULATION:
			/*
				TODO: Not support. For encryption issue.
			*/
			nextProto = 0xFF;
			status = false;
			break;

		default:
			nextProto = 0xFF;
			status = false;			
			break;
	}

	*pProto = nextProto;
	*pOffset += extLen;
	//printk("%s(): nextProto = 0x%x!, offset=0x%x!\n", __FUNCTION__, nextProto, offset);
	
	return status;
	
}

static inline BOOLEAN IsSupportedMldMsg(UINT8 MsgType) 
{
	BOOLEAN result = false;
	//printk("IsSupportedMldMsg=[%d]\n", MsgType);
	switch(MsgType)
	{
		case MLD_V1_LISTENER_REPORT:
		case MLD_V1_LISTENER_DONE:
		case MLD_V2_LISTERNER_REPORT:
			result = true;
			break;
		default:
			result = false;
			break;
	}

	return result;
}

int passIPv6mcastfromLAN(struct sk_buff *skb, int todo)
{
	struct sk_buff *ptskb;
	
	if (todo == 0)
		return -1;
	
	ptskb = skb_clone(skb, GFP_ATOMIC);
	if(ptskb == NULL)
	{
		printk("passIPv6mcastfromLAN: failed to clone packet for IPv6 passthru(mcast) from LAN to WAN...\n");
	}
	else
	{

		//printk("=== passIPv6mcastfromLAN: IPv6 passthru(mcast) from LAN to WAN... ===\n");
		//ptskb->pkt_type = PACKET_OUTGOING;
		ptskb->dev = dev_get_by_name ( &init_net, _WAN_if_name_ );
		skb_push( ptskb, ETH_HLEN );
		dev_queue_xmit( ptskb );

	}
	return 0;
}


// IF statement is designed to avoid unnecessary processing
int parseWANPkt(struct sk_buff *skb, int fromWAN, int ipv6passthru)	
{
	unsigned long Now = (unsigned long)jiffies;
	PUCHAR pDstMacAddr = eth_hdr(skb)->h_dest;
	int insertPoint = 0; // don't care
	int search;
	int todo = 0;
	BOOLEAN v4=false, v6=false;

	// if the function is disabled, we don't go further
	if( (igmp_snoop_enabled == 1 && (v4=isIgmpMacAddr(pDstMacAddr)))
			|| (mld_snoop_enabled == 1 && (v6=isMldMacAddr(pDstMacAddr))) )
	{
		checkMldAgingTime();
		
		if (ipv6passthru==1 && fromWAN==0 && v6) // if packets finally are multicast, do not need to call "passIPv6mcastfromLAN" (will be done in br_forward.c)
		{
			todo = 1;
		}
		
		if ( fromWAN == 0 && memcmp( skb->dev->name , "ra" , 2 ) == 0 ) // when mcast packets come from 2.4G or 5G, no need to do snooping (forward mcast directly)
		{
			return 0;
		}	
		
		if (v6 && (isIPv6ExceptionMacAddr(pDstMacAddr) || isICMPv6Pkt(skb)))
		{
			//printk("parseWANPkt: IPv6 exception...\n");
			return 0;
		}
		else if (v4 && (isIPv4ExceptionMacAddr(pDstMacAddr)))
		{
			//printk("parseWANPkt: IPv4 exception...\n");
			return 0;
		}
		
		search = isGroupexist(pDstMacAddr, &insertPoint);
		
		if(search == -1)
		{
			// Drop normal multicast packet, let ICMPv6 pass
			// When the packet here is for IGMP, just drop it
			//if(mld_snoop_enabled == 0 || isICMPv6Pkt(skb) == 0)
			{
				//printk("parseWANPkt: this packet should be dropped, dropping now...\n");
				//return -1;
			}
			if ( (v6 && (isIPv6ExceptionMacAddr(pDstMacAddr))) || (v4 && (isIPv4ExceptionMacAddr(pDstMacAddr))))
			{
				return 0;
			}
			else
			{
				passIPv6mcastfromLAN(skb, todo);	
				kfree_skb(skb);	//drop packet
				return -1;
			}
		}
		else
		{
			// Need to clone packet and unicast to all
			//printk("parseWANPkt: found at index: %d, need to unicast it...\n", search);
			updateMldAgingTime(search);

			//if group attribute is multicast or member has one multicast do multicast
			//else do multicast to unicast
			if( GTK_IGMPMLDTbl[search].Group_multiFlag == 0 )
			{
				//check which interface need to do multicast
				int  IFMulticast_flag = checkIF2Multicast(search);
				//if( jiffies % 40 == 0 )
				//	printk("== checkIF2Multicast[ %03x ] ==\n", IFMulticast_flag);
				
				if( (IFMulticast_flag & 0x100) == 0x100)
				{
					return 0;
				}
				
				passIPv6mcastfromLAN(skb, todo);	
				
				if( (IFMulticast_flag & 0x001) == 0x001)
				{
					if(( IFMulticast_flag & 0x010) != 0x010 )
					{
						skb->pkt_type = PACKET_OUTGOING;
						skb->dev = dev_get_by_name ( &init_net, WLANIFNAME1_2G );
						skb_push( skb, ETH_HLEN );
						//dev_queue_xmit( skb );
						if (0 > dev_queue_xmit(skb)) 
						{
							printk("dev_queue_xmit skbCpy2G error(1)\n"); 
						}
					}
					else
					{
						struct sk_buff *skbCpy2G;
						skbCpy2G = skb_clone(skb, GFP_ATOMIC);
						
						skbCpy2G->pkt_type = PACKET_OUTGOING;
						skbCpy2G->dev = dev_get_by_name ( &init_net, WLANIFNAME1_2G );
						skb_push( skbCpy2G, ETH_HLEN );
						//dev_queue_xmit( skb );
						if (0 > dev_queue_xmit(skbCpy2G)) 
						{
							printk("dev_queue_xmit skbCpy2G error(2)\n"); 
						}
					}
				}
				if( (IFMulticast_flag & 0x010) == 0x010)
				{
					skb->pkt_type = PACKET_OUTGOING;
					skb->dev = dev_get_by_name ( &init_net, WLANIFNAME1_5G );
					skb_push( skb, ETH_HLEN );
					//dev_queue_xmit( skb );
					if (0 > dev_queue_xmit(skb)) 
					{
						printk("dev_queue_xmit skbCpy5G error\n"); 
					}
				}
				return 1;
			}
			else
			{
				passIPv6mcastfromLAN(skb, todo);	
				Multi2Unicast(skb, search, fromWAN);
				return 1;
			}
		}
	}
	
	return 0;
}

void parseMacStr2Array(char *mac, char *array)	//remove ":" mac address save to array
{
	//printk("===============================================================\n");
	//printk("mac: %s\n", mac);
	//printk("===============================================================\n");
	sscanf(mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &array[0], &array[1], &array[2], &array[3], &array[4], &array[5]);
	//printk("MAC: %02X-%02X-%02X-%02X-%02X-%02X\n", array[0], array[1], array[2], array[3], array[4], array[5]);
	//printk("===============================================================\n");
}

int isICMPv6Pkt(struct sk_buff *skb)
{
	UINT16 IpProtocol = ntohs(eth_hdr(skb)->h_proto);
	PUCHAR pIpHeader;
	
	if(IpProtocol != ETH_P_IPV6)
		return 0;
	
	do
	{
		pIpHeader = (PUCHAR)(ipv6_hdr(skb));
		
		if(pIpHeader == NULL)
		{
			return 0;
		}
		
		PRT_IPV6_HDR pIpv6Hdr = (PRT_IPV6_HDR)(pIpHeader);
		UINT8 nextProtocol = pIpv6Hdr->nextHdr;
		UINT32 offset = IPV6_HDR_LEN;
		
		while(nextProtocol != IPV6_NEXT_HEADER_ICMPV6)
		{
			if(IPv6ExtHdrHandle((RT_IPV6_EXT_HDR *)(pIpHeader + offset), &nextProtocol, &offset) == false)
				break;
		}
		
		if(nextProtocol == IPV6_NEXT_HEADER_ICMPV6)
		{
			return 1;
		}
		
	}while(false);
	
	return 0;
}

BOOLEAN igmp_mld_switch( void )
{
	if(igmp_snoop_enabled == 1 || mld_snoop_enabled == 1)
		return true;
	else	
		return false;
}

int	proc_igmp_read( char *page , char **start , off_t off , int count , int *eof , void *data )
{
	int ret = 0;

	if ( igmp_snoop_enabled == 1 ) 
	{
		showIGMPMLDtable();
		//ret = sprintf( page , "igmp_snoop is enabled...\n" );
	} 
	else 
	{
		ret = sprintf ( page , "igmp_snoop is disabled...\n" );
	}

	return	ret;
}

int	proc_igmp_write( struct file *file , const char *buffer , unsigned long count , void *data )
{
	// echo "1"> ; echo "1" > ; echo 1 > ; echo '1'>; echo '1' > ; /proc/igmp_snoop
	unsigned char tmp[6];
	memset( tmp, 0x00, sizeof(tmp) );
	
	if ( copy_from_user(tmp, buffer, count-1) ) 
	{
		return -1;
	}
	
	if( *buffer == NULL )
	{	
		if(igmp_snoop_enabled != 0)
		{
			igmp_snoop_enabled = 0;
			if(mld_snoop_enabled == 0)
				InitGTK_IGMPMLDTbl(); // reset
		}
		//showIGMPMLDtable();
		printk("igmp_snoop: disabled\n");
	}
	else
	{
		//parse input
		char * InAgingTime = strchr( tmp, ',' );
		if( InAgingTime != NULL)
			*InAgingTime++ = '\0';			
		
		//printk("=== [TEST] IGMP buffer: %s , tmp: %s , InAgingTime: %s ===\n", buffer, tmp, InAgingTime);
		
		//if(*buffer == '1')
		if( !strcmp(tmp,"1") )
		{
			igmp_snoop_enabled = 1;
			showIGMPMLDtable();
			printk("igmp_snoop: enabled\n");
		}
		else
		{
			if(igmp_snoop_enabled != 0)
			{
				igmp_snoop_enabled = 0;
				if(mld_snoop_enabled == 0)
					InitGTK_IGMPMLDTbl(); // reset
			}
			//showIGMPMLDtable();
			printk("igmp_snoop: disabled\n");
		}
		
		if(InAgingTime != NULL)
		{
			if( simple_strtol(InAgingTime, NULL, 10) >= 0 && simple_strtol(InAgingTime, NULL, 10) <=3600 )
			{
				MldAgingTime = (unsigned long)(simple_strtol(InAgingTime, NULL, 10)* HZ);
			}
			else
			{
				printk("=== (IGMP) InAgingTime input is error, set to Default value(300) ===\n");
				MldAgingTime = 300 * HZ;
			}
		}
		else
		{
			if(igmp_snoop_enabled != 0)
			{			
				printk("=== (IGMP) InAgingTime is null set to default ===\n");
				MldAgingTime = 300 * HZ;
			}
		}
	}	
	
	return	count;
}

int	proc_mld_read( char *page , char **start , off_t off , int count , int *eof , void *data )
{
	int ret = 0;

	if ( mld_snoop_enabled == 1 ) 
	{
		showIGMPMLDtable();
		//ret = sprintf( page , "mld_snoop is enabled...\n" );
	} 
	else 
	{
		ret = sprintf ( page , "mld_snoop is disabled...\n" );
	}

	return	ret;
}

int	proc_mld_write( struct file *file , const char *buffer , unsigned long count , void *data )
{
	// echo "1"> ; echo "1" > ; echo 1 > ; echo '1'>; echo '1' > ; /proc/mld_snoop
	unsigned char tmp[6];
	memset( tmp, 0x00, sizeof(tmp) );

	if ( copy_from_user(tmp, buffer, count-1) ) 
	{
		return -1;
	}
	
	if( *buffer == NULL )
	{	
		if(mld_snoop_enabled != 0)
		{
			mld_snoop_enabled = 0;
			if(igmp_snoop_enabled == 0)
				InitGTK_IGMPMLDTbl(); // reset
		}
		//showIGMPMLDtable();
		printk("mld_snoop: disabled\n");
	}
	else
	{
		//parse input
		char * InAgingTime = strchr( tmp, ',' );
		if( InAgingTime != NULL)
			*InAgingTime++ = '\0';			
		
		//printk("=== [TEST] MLD buffer: %s , tmp: %s , InAgingTime: %s ===\n", buffer, tmp, InAgingTime);
		
		//if(*buffer == '1')
		if( !strcmp(tmp,"1") )
		{
			mld_snoop_enabled = 1;
			showIGMPMLDtable();
			printk("mld_snoop: enabled\n");
		}
		else
		{
			if(mld_snoop_enabled != 0)
			{
				mld_snoop_enabled = 0;
				if(igmp_snoop_enabled == 0)
					InitGTK_IGMPMLDTbl(); // reset
			}
			//showIGMPMLDtable();
			printk("mld_snoop: disabled\n");
		}
		
		if(InAgingTime != NULL)
		{
			if( simple_strtol(InAgingTime, NULL, 10) >= 0 && simple_strtol(InAgingTime, NULL, 10) <=3600 )
			{
				MldAgingTime = (unsigned long)(simple_strtol(InAgingTime, NULL, 10)* HZ);
			}
			else
			{
				printk("=== (MLD) InAgingTime input is error, set to Default value(300) ===\n");
				MldAgingTime = 300 * HZ;
			}
		}
		else
		{
			if(mld_snoop_enabled != 0)
			{			
				printk("=== (MLD) InAgingTime is null set to default ===\n");
				MldAgingTime = 300 * HZ;
			}
		}
	}
	
	return	count;
}

int igmp_snoop_system_configuration( void )
{
	igmp_snoop_enabled = 0;
	
	if ( igmp_snoop == NULL ) 
	{
		igmp_snoop = create_proc_entry( "igmp_snoop" , 0644 , NULL );
		if ( igmp_snoop == NULL ) 
		{
			printk ( "igmp_snoop : create_proc_entry ... failed\n" );
		} 
		else 
		{
			igmp_snoop->read_proc = proc_igmp_read;
			igmp_snoop->write_proc = proc_igmp_write;
			return	0;
		}
	} 
	else 
	{
		printk ( "igmp_snoop : proc_entry named igmp_snoop has been created one moment ago.\n" );
	}

	return	-1;
	
}

int mld_snoop_system_configuration( void )
{
	mld_snoop_enabled = 0;
	
	if ( mld_snoop == NULL ) 
	{
		mld_snoop = create_proc_entry( "mld_snoop" , 0644 , NULL );
		if ( mld_snoop == NULL ) 
		{
			printk ( "mld_snoop : create_proc_entry ... failed\n" );
		} 
		else 
		{
			mld_snoop->read_proc = proc_mld_read;
			mld_snoop->write_proc = proc_mld_write;
			return	0;
		}
	} 
	else 
	{
		printk ( "mld_snoop : proc_entry named mld_snoop has been created one moment ago.\n" );
	}

	return	-1;
	
}

int	proc_snoop_mac_read( char *page , char **start , off_t off , int count , int *eof , void *data )
{
	int ret = 0;

	if ( snoop_mac_enabled == 1 ) 
	{
		showMulticastTable();
	} 
	else 
	{
		ret = sprintf ( page , "snoop_mac is disabled...\n" );
	}

	return	ret;
}

int	proc_snoop_mac_write( struct file *file , const char *buffer , unsigned long count , void *data )
{
	unsigned char tmp[20];
	char * M2U_flag;
	char flag[2];
	unsigned char	MacArray[ETH_ADDR_LEN];
	
	memset( MacArray, '\0', ETH_ADDR_LEN);
	memset( tmp, 0x00, sizeof(tmp) );
	memset( flag, 0x00, sizeof(flag) );

	if ( copy_from_user(tmp, buffer, count-1) ) 
	{
		return -1;
	}
	
	if( *buffer == NULL )
	{	
		showIGMPMLDtable();
		printk("mld_snoop: disabled\n");
	}
	else
	{
		snoop_mac_enabled = 1;
		
		//parse input
		M2U_flag = strchr( tmp, ',' );
		if( M2U_flag != NULL)
			*M2U_flag++ = '\0';

		//printk("=== [TEST] mld_snoop buffer: %s , Mac: %s , M2U_flag: %s , strlen(mac): %d ===\n", buffer, tmp, M2U_flag, strlen(tmp)) ;
		
		if( strlen(tmp) != 17 )
		{
			printk("snoop_mac: input mac address invalid..\n");
		}
		else
		{
			parseMacStr2Array(tmp, MacArray);
			//update mac and M2U_flag
			if(M2U_flag != NULL)
			{
				if( simple_strtol(M2U_flag, NULL, 10) == 0 || simple_strtol(M2U_flag, NULL, 10) == 1 )
				{
					//printk("=== set update M2U_flag[%d] ===\n", simple_strtol(M2U_flag, NULL, 10));	
					if(insertMAC(MacArray, (int)simple_strtol(M2U_flag, NULL, 10) ))
						updateMacM2UFlag(MacArray, (int)simple_strtol(M2U_flag, NULL, 10) );
				}
				else if( simple_strtol(M2U_flag, NULL, 10) == 2 )
				{
					//printk("== [TEST MODE insertMAC] ==\n");										
					if(insertMAC(MacArray, 1))
						updateMacM2UFlag(MacArray, 1 );
				}
				else if( simple_strtol(M2U_flag, NULL, 10) == 3 )
				{
					//printk("== [TEST MODE removeMAC] ==\n");
					removeMAC(MacArray);
				}
				else
				{
					printk("=== (mld_snoop) M2U_flag input is error, set to Default value(1) ===\n");
					updateMacM2UFlag(MacArray, 1 );
				}
			}
			else
			{
				if(mld_snoop_enabled != 0)
				{			
					printk("=== (mld_snoop) M2U_flag is null set to default ===\n");
					updateMacM2UFlag(MacArray, 1 );
				}
			}
		}		
	}

	
	
	return	count;
}

int snoop_mac_system_configuration( void )
{
	snoop_mac_enabled = 0;
	
	if ( snoop_mac == NULL ) 
	{
		snoop_mac = create_proc_entry( "snoop_mac" , 0644 , NULL );
		if ( snoop_mac == NULL ) 
		{
			printk ( "snoop_mac : create_proc_entry ... failed\n" );
		} 
		else 
		{
			snoop_mac->read_proc = proc_snoop_mac_read;
			snoop_mac->write_proc = proc_snoop_mac_write;
			return	0;
		}
	} 
	else 
	{
		printk ( "snoop_mac : proc_entry named mld_snoop has been created one moment ago.\n" );
	}

	return	-1;
	
}
//*******************End of igmp_mld_db.c****************************************************
