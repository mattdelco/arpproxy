/*
 * Copyright 2025 Matthew Delco
 * 
 * This file is part of Arpproxy.
 * 
 * Arpproxy is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) anylater version.
 * 
 * Arpproxy is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 * You should have received a copy of the GNU General Public License
 * along with Arpproxy. If not, see <https://www.gnu.org/licenses/>.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "arpproxy.h"

#include "recvstate.h"

void InitRecvState(RecvState *s) {
  s->recv_sock = -1;
  s->net_interface = NULL;
  for (int i = 0; i < ARRAYSIZE(s->other_interfaces); ++ i) {
    s->other_interfaces[i] = NULL;
  }
  s->num_other_interfaces = 0;
  memset(&(s->local_ip), 0, sizeof s->local_ip);
  memset(&(s->local_mac), 0, sizeof s->local_mac);
  struct sockaddr_ll device_sockaddr = {
    .sll_family = AF_PACKET,
    .sll_halen = MAC_LEN,
    .sll_protocol = htons(ETH_P_ARP),
  };
  memcpy(&(s->device_sockaddr), &device_sockaddr, sizeof device_sockaddr);
  memset(&(s->router), 0, sizeof s->router);
  s->have_router = 0;
  s->router_priority = UINT32_MAX;
}

int RecvStateIsValid(const RecvState *s) {
  return s->recv_sock >= 0;
}

void FreeRecvState(RecvState *s) {
  if (s->recv_sock >= 0) {
    close(s->recv_sock);
    s->recv_sock = -1;
  }
  free(s->net_interface);
  s->net_interface = NULL;
  for (int i = 0; i < ARRAYSIZE(s->other_interfaces); ++ i) {
    free(s->other_interfaces[i]);
    s->other_interfaces[i] = NULL;
  }
  InitRecvState(s);
}

// Scan all the adapters to find a NIC to use.  The name of all
// NICs is added to 'other_interfaces' (with count in
// 'num_other_interfaces'), while the name of the primary NIC
// selected is placed in 'net_interface' (and its IP address in
// 'local_ip'). Returns 1 on error, 0 on success.
static int ScanAdapters(RecvState *s) {
  struct ifaddrs *ifaces = NULL;

  // Scan all the NICs in the system to find one to use. We generally
  // expect to find at most 3 NICs in a Raspberry Pi (one wired,
  // one wireless, and one loopback).  We'll favor the wired if both
  // exist. We'll record the name of the NIC and also record the name
  // of the other NICs (it'll make it easier to detect when a new
  // [vs already known] NIC appears).
  int status = getifaddrs(&ifaces);
  if (status < 0) {
    aplog("Failed to get network interfaces: %d %u\n",
	  status, errno);
    return 1;
  }

  struct ifaddrs *iface = ifaces;
  while (iface) {
    if (debug) {
      aplog("Interface: %s with flags 0x%x\n",
	    iface->ifa_name, iface->ifa_flags);
    }
    if (!iface->ifa_addr) {
      if (debug) {
	aplog("Skipping interface without address: %s flags 0x%x\n",
	      iface->ifa_name, iface->ifa_flags);
      }
      iface = iface->ifa_next;
      continue;
    }
    // Skip the loopback interface.
    if (iface->ifa_flags & IFF_LOOPBACK) {
      if (debug) {
	aplog("Skipping loopback interface: %s flags 0x%x family %d\n",
	      iface->ifa_name, iface->ifa_flags,
	      iface->ifa_addr->sa_family);
      }
      iface = iface->ifa_next;
      continue;
    }
    // Skip the interface if it's not IPv4.
    if (iface->ifa_addr->sa_family != AF_INET) {
      if (debug) {
	// AF_PACKET=17, AF_INET6=10
	aplog("Skipping non-ipv4 interface: %s family %u\n",
	      iface->ifa_name, iface->ifa_addr->sa_family);
      }
      iface = iface->ifa_next;
      continue;
    }
    // Skip the interface if it's not up/running or doesn't have broadcast.
    if (!(iface->ifa_flags & IFF_UP) || !(iface->ifa_flags & IFF_RUNNING) ||
	!(iface->ifa_flags & IFF_BROADCAST)) {
      aplog("Interface %s with flags 0x%x family %u "
	    "doesn't have up/running broadcast interface\n",
	    iface->ifa_name, iface->ifa_flags,
	    iface->ifa_addr->sa_family);
      iface = iface->ifa_next;
      continue;
    }

    // The NIC is suitable, so add it to the list.
    if (s->num_other_interfaces < ARRAYSIZE(s->other_interfaces)) {
      s->other_interfaces[s->num_other_interfaces] = strdup(iface->ifa_name);
      if (!s->other_interfaces[s->num_other_interfaces]) {
	aplog("Failed to dup interface name: %s\n", iface->ifa_name);
      } else {
	++s->num_other_interfaces;
      }
    } else {
      aplog("ERROR: need to increase MAX_ALT_INTERFACES\n");
    }
    
    // If we haven't already picked a NIC (or we previously picked
    // wireless and now see a wired NIC) then select this NIC for use.
    // NOTE: in my experience a wired USB NIC consumes more electrical
    // power than a wireless NIC.  This check used to see if the existing
    // interface started with 'w' but has been broadened to != 'e'.
    if (!s->net_interface || (s->net_interface[0] != 'e' && iface->ifa_name[0] == 'e')) {
      if (debug) {
	aplog("Considering interface: %s with flags 0x%x\n",
	      iface->ifa_name, iface->ifa_flags);
      }
      char *to_free = s->net_interface;
      s->net_interface = strdup(iface->ifa_name);
      if (!s->net_interface) {
	aplog("Failed to dup interface name: %s\n", iface->ifa_name);
	// Go back to using prior nic
	s->net_interface = to_free;
	to_free = NULL;
      } else {
	// Record the IP address of the NIC.
	memcpy(&(s->local_ip), iface->ifa_addr, sizeof s->local_ip);
      }
      free(to_free);
    }
    iface = iface->ifa_next;
  }
  freeifaddrs(ifaces);

  return 0;
}

int FindAdapter(RecvState *s) {
  FreeRecvState(s);

  // Create a socket for sending and receiving traffic.
  s->recv_sock = socket(PF_PACKET, SOCK_RAW | SOCK_NONBLOCK, htons(ETH_P_ARP));
  if (s->recv_sock < 0) {
    aplog("Failed to allocate recv socket: %d\n", errno);
    return 1;
  }

  if (ScanAdapters(s)) {
    FreeRecvState(s);
    return 1;
  }

  time_t now = time(NULL);
  if (!s->net_interface) {
    aplog("Failed to determine a suitable interface (time is %ld)\n", now);
    FreeRecvState(s);
    return 1;
  }
  aplog("Using interface: %s (time is %ld)\n", s->net_interface, now);

  // Query the MAC address of the interface.
  int failed = 0;
  struct ifreq ifr = {0};
  snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", s->net_interface);

  if (ioctl(s->recv_sock, SIOCGIFHWADDR, &ifr) < 0) {
    aplog("Failed to get source MAC address: %d\n", errno);
    failed = 1;
  } else if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER) {
    aplog("Interface %s is not Ethernet (hwaddr family %u\n",
	  s->net_interface, ifr.ifr_hwaddr.sa_family);
    failed = 1;
  }
  if (failed) {
    FreeRecvState(s);
    return 1;
  }

  memcpy(&(s->local_mac), ifr.ifr_hwaddr.sa_data, sizeof s->local_mac);
  if (debug) {
    aplog("Local MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
	  s->local_mac[0], s->local_mac[1], s->local_mac[2],
	  s->local_mac[3], s->local_mac[4], s->local_mac[5]);
  }
  memcpy(&(s->device_sockaddr.sll_addr), &(s->local_mac), sizeof s->local_mac);

  // Lookup the interface number.
  if ((s->device_sockaddr.sll_ifindex = if_nametoindex(s->net_interface)) == 0) {
    aplog("Failed to obtain interface index for %s: %d\n",
	  s->net_interface, errno);
    FreeRecvState(s);
    return 1;
  }
  if (debug) {
    aplog("Index for interface %s is %i\n", s->net_interface,
	  s->device_sockaddr.sll_ifindex);
  }

  // Bind the socket to the selected interface so we don't receive duplicate
  // ARPs from other interfaces (when multiple are active).
  if (bind(s->recv_sock, (struct sockaddr *)&s->device_sockaddr,
	   sizeof s->device_sockaddr) < 0) {
    aplog("Failed to bind recv socket to %s: %d\n", s->net_interface, errno);
    FreeRecvState(s);
    return 1;
  }

  // Request promiscuous mode on the interface. Broadcast ARPs aren't
  // received if this isn't used.
  struct packet_mreq request = {
    .mr_ifindex = s->device_sockaddr.sll_ifindex,
    .mr_type = PACKET_MR_PROMISC,
  };
  int status = setsockopt(s->recv_sock, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
			  &request, sizeof request);
  if (status != 0) {
    aplog("Add membership failed: %d %d\n", status, errno);
    FreeRecvState(s);
    return 1;
  }
  return 0;
}
