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

#include <errno.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "arpproxy.h"
#include "parsenl.h"
#include "recvstate.h"

int IsKnownInterface(const RecvState *state, const char *name);

int SendRouteQuery(int nl) {
  struct {
    struct nlmsghdr header;
    struct rtmsg message;
  } request = {0};

  request.header.nlmsg_len = NLMSG_LENGTH(sizeof request.message);
  request.header.nlmsg_type = RTM_GETROUTE;
  // NLM_F_DUMP seems to be needed to get default route.
  request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  request.header.nlmsg_seq = time(NULL);
  request.message.rtm_family = AF_INET;
  request.message.rtm_table = RT_TABLE_MAIN;
  request.message.rtm_scope = RT_SCOPE_UNIVERSE;
  request.message.rtm_type = RTN_UNICAST;
  if (send(nl, &request, request.header.nlmsg_len, 0) < 0) {
    aplog("Failed to send route request: %d\n", errno);
    return -1;
  }
  if (debug) {
    aplog("Sent route request\n");
  }
  return 0;
}

int CheckCanIgnore(RecvState *state, struct nlmsghdr *msg, ssize_t len) {
  int can_ignore = 1;

  // Loop through all the messages
  for (struct nlmsghdr * nh = msg; NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len)) {
    if (nh->nlmsg_flags & NLM_F_DUMP_INTR) {
      aplog("Netlink dump interrupted, scheduling refresh\n");
      can_ignore = 0;
    }
    if (nh->nlmsg_type == NLMSG_DONE) {
      if (debug) {
	aplog("Got a done message\n");
      }
      break;
    }
    if (nh->nlmsg_type == NLMSG_ERROR) {
      struct nlmsgerr *err = NULL;
      if (nh->nlmsg_len < NLMSG_LENGTH(sizeof *err)) {
	aplog("Got truncated error message\n");
	can_ignore = 0;
	break;
      }
      err = NLMSG_DATA(nh);
      if (err->error != 0) {
	aplog("Got netlink error message: %d\n", err->error);
	can_ignore = 0;
	break;
      }
      continue;
    }
    if (debug) {
      aplog("Got netlink msg type %u len %u flags 0x%x seq %u pid %u\n",
	    nh->nlmsg_type, nh->nlmsg_len, nh->nlmsg_flags, nh->nlmsg_seq, nh->nlmsg_pid);
    }
    switch (nh->nlmsg_type) {
    case RTM_DELADDR:
    case RTM_NEWADDR: {
      struct ifaddrmsg *addr_msg = NULL;
      if (nh->nlmsg_len < NLMSG_LENGTH(sizeof *addr_msg)) {
	aplog("Got truncated addr message: %u\n", nh->nlmsg_len);
        can_ignore = 0;
	continue;
      }
      addr_msg = NLMSG_DATA(nh);
      const char *msg_type_string = nh->nlmsg_type == RTM_NEWADDR ? "new" : "del";
      if (debug || nh->nlmsg_type == RTM_DELADDR) {
	aplog("Got netlink %s addr fam %u prefixlen %u flags %u scope %u link index %u\n",
	      msg_type_string,
	      addr_msg->ifa_family, addr_msg->ifa_prefixlen, addr_msg->ifa_flags,
	      addr_msg->ifa_scope, addr_msg->ifa_index);
      }
      // don't care about addr_msg->ifa_prefixlen
      // don't care about addr_msg->ifa_flag
      // don't care about addr_msg->ifa_scope
      if (addr_msg->ifa_family != AF_INET) {
	aplog("Got unexpected family %u\n", addr_msg->ifa_family);
	can_ignore = 0;
	continue;
      }
      // For now we'll not ignore any delete message
      if (nh->nlmsg_type == RTM_DELADDR) {
	if (addr_msg->ifa_index == (uint32_t)state->device_sockaddr.sll_ifindex) {
          can_ignore = 0;
	  if (debug) {
	    aplog("Not ignoring delete message\n");
	  }
	}
	continue;
      }
      // RTM_NEWADDR
      if (!RecvStateIsValid(state)) {
	time_t now = time(NULL);
	aplog("Don't currently have an adapter, "
	      "so not ignoring message (time is %ld)\n", now);
	can_ignore = 0;
	continue;
      }

      int all_attr_len = nh->nlmsg_len - NLMSG_LENGTH(sizeof *addr_msg);
      void *local_addr = NULL;
      const char *interface_name = NULL;
      int for_this_interface =
	(addr_msg->ifa_index == (uint32_t)state->device_sockaddr.sll_ifindex);
      for (struct rtattr *attr = IFA_RTA(addr_msg); RTA_OK(attr, all_attr_len);
	   attr = RTA_NEXT(attr, all_attr_len)) {
	int attr_len = RTA_PAYLOAD(attr);
	if (debug) {
	  aplog("Got netlink %saddr attr type %u len %u\n",
		msg_type_string, attr->rta_type, attr_len);
	}
	switch(attr->rta_type) {
	// Header file says IFA_ADDRESS is a prefix address, which
	// for point-to-point interfaces is the destination address.
	case IFA_ADDRESS:
	  if (attr_len != sizeof state->local_ip.sin_addr) {
	    aplog("Interface address not expected length: %d\n", attr_len);
	    can_ignore = 0;
	  } else if (!local_addr) {	    
	    local_addr = RTA_DATA(attr);
	    if (debug) {
              uint32_t addr = 0;
              memcpy(&addr, local_addr, sizeof addr);
              aplog("Interface IP 0x%08x\n", addr);
            }
	  }
	  break;
	case IFA_LOCAL:
	  if (attr_len != sizeof state->local_ip.sin_addr) {
	    aplog("Local IP not expected length: %d\n", attr_len);
	    can_ignore = 0;
	  } else {
	    local_addr = RTA_DATA(attr);
	    if (debug) {
	      uint32_t addr = 0;
	      memcpy(&addr, local_addr, sizeof addr);
	      aplog("Interface local IP 0x%08x\n", addr);
	    }
	  }
	  break;
	case IFA_LABEL: {
	  const char *label = RTA_DATA(attr);
	  if (attr_len <= 0 || label[attr_len - 1] != '\0') {
	    aplog("Unterminated IFA_LABEL attribute\n");
	    can_ignore = 0;
	  } else {
	    interface_name = label;
	    if (debug) {
	      aplog("Interface name %s\n", interface_name);
	    }
	  }
	  break;
	}
	case IFA_BROADCAST:
	  // Don't care about this.
	  if (debug) {
	    aplog("Ignoring broadcast attribute\n");
	  }
	  break;
	case IFA_FLAGS:
	  // Don't care about this.
	  if (debug) {
            aplog("Ignoring flags attribute\n");
          }
	  break;
	case IFA_CACHEINFO:
	  // Don't care about this.
	  if (debug) {
            aplog("Ignoring cache attribute\n");
          }
	  break;
	default:
	  // Likely don't care about IFA_UNSPEC, IFA_ANYCAST,
	  // IFA_MULTICAST, IFA_RT_PRIORITY, IFA_TARGET_NETNSID,
	  // or IFA_PROTO but won't ignore them until they've
	  // actually been seen.
	  aplog("Got unexpected attr type %u len %u\n",
		attr->rta_type, attr_len);
	  can_ignore = 0;
	}
      }
      if (debug && local_addr && interface_name) {
	uint32_t addr = 0;
	memcpy(&addr, local_addr, sizeof addr);
	aplog("Notification for interface %s with IP 0x%08x\n",
	      interface_name, addr);
      }
      if (interface_name) {
	if (!IsKnownInterface(state, interface_name)) {
	  aplog("Interface not recognized: %s\n", interface_name);
	  can_ignore = 0;
	} else if (debug) {
	   aplog("Recognized interface: %s\n", interface_name);
	}
      } else if (!for_this_interface) {
	can_ignore = 0;
      }

      // We only care about addr change if it's for this interface.
      if (for_this_interface) {
	if (!local_addr) {
	  can_ignore = 0;
	} else if (memcmp(&(state->local_ip.sin_addr), local_addr,
			  sizeof state->local_ip.sin_addr)) {
	  uint32_t old_value = 0, new_value = 0;
	  memcpy(&old_value, &(state->local_ip.sin_addr), sizeof old_value);
	  memcpy(&new_value, local_addr, sizeof new_value);
	  aplog("Interface IP changed from 0x%08x to 0x%08x\n",
		old_value, new_value);
	  can_ignore = 0;
	} else if (debug) {
	  uint32_t value = 0;
	  memcpy(&value, &(state->local_ip.sin_addr), sizeof value);
	  aplog("Interface IP matched expectation: 0x%08x\n",
                value);
	}
      }
      break;
    }
    case RTM_DELROUTE:
    case RTM_NEWROUTE: {
      struct rtmsg *route_msg = NULL;
      if (nh->nlmsg_len < NLMSG_LENGTH(sizeof *route_msg)) {
	aplog("Got truncated route message: %u\n", nh->nlmsg_len);
	can_ignore = 0;
	continue;
      }
      route_msg = NLMSG_DATA(nh);
      if (debug) {
        aplog("Got netlink %s route fam %u destlen %u srclen %u tos %u "
	      "table %u proto %u scope %u type %u flags %u\n",
	      nh->nlmsg_type == RTM_NEWROUTE ? "new" : "del",
	      route_msg->rtm_family, route_msg->rtm_dst_len, route_msg->rtm_src_len,
	      route_msg->rtm_tos, route_msg->rtm_table, route_msg->rtm_protocol,
	      route_msg->rtm_scope, route_msg->rtm_type, route_msg->rtm_flags);
      }
      if (route_msg->rtm_family != AF_INET) {
        aplog("Got unexpected route family %u\n", route_msg->rtm_family);
        continue;
      }
      int all_attr_len = nh->nlmsg_len - NLMSG_LENGTH(sizeof *route_msg);
      int have_gateway = 0;
      uint32_t gateway = 0;
      int have_oif = 0;
      int oif = 0;
      uint32_t table = route_msg->rtm_table;
      // 'priority' set to 0 since RTA_PRIORITY attribute omitted when a route has metric 0
      uint32_t priority = 0;
      for (struct rtattr *attr = RTM_RTA(route_msg); RTA_OK(attr, all_attr_len);
           attr = RTA_NEXT(attr, all_attr_len)) {
        int attr_len = RTA_PAYLOAD(attr);
        if (debug) {
          aplog("Got netlink route attr type %u len %u\n",
		attr->rta_type, attr_len);
        }
        switch(attr->rta_type) {
        case RTA_DST: {
	  uint32_t dest = 0;
	  if (attr_len != sizeof dest) {
	    aplog("Unexpected size %d for RTA_DST\n", attr_len);
	  } else if (debug) {
	    memcpy(&dest, RTA_DATA(attr), sizeof dest);
	    aplog("Route dest IP 0x%08x\n", dest);
	  }
	  break;
	}
	case RTA_GATEWAY: {
          if (attr_len != sizeof gateway) {
            aplog("Unexpected size %d for RTA_GATEWAY\n", attr_len);
          } else {
	    have_gateway = 1;
	    memcpy(&gateway, RTA_DATA(attr), sizeof gateway);
	    if (debug) {
	      aplog("Route gateway 0x%08x\n", gateway);
	    }
	  }
          break;
        }
	case RTA_OIF: {
	  if (attr_len != sizeof oif) {
	    aplog("Unexpected size %d for RTA_OIF\n", attr_len);
	  } else {
	    have_oif = 1;
	    memcpy(&oif, RTA_DATA(attr), sizeof oif);
	    if (debug) {
	      aplog("Route oif 0x%08x\n", oif);
	    }
	  }
          break;
        }
	case RTA_PRIORITY: {
          if (attr_len != sizeof priority) {
            aplog("Unexpected size %d for RTA_PRIORITY\n", attr_len);
          } else {
	    memcpy(&priority, RTA_DATA(attr), sizeof priority);
	    if (debug) {
	      aplog("Route priority 0x%08x\n", priority);
	    }
          }
          break;
        }
        case RTA_TABLE: {
          if (attr_len != sizeof table) {
            aplog("Unexpected size %d for RTA_TABLE\n", attr_len);
          } else {
	    memcpy(&table, RTA_DATA(attr), sizeof table);
	    if (debug) {
	      aplog("Route table 0x%08x\n", table);
	    }
          }
          break;
        }
	case RTA_UID: {
	  uint32_t uid = 0;
          if (attr_len != sizeof uid) {
            aplog("Unexpected size %d for RTA_UID\n", attr_len);
          } else if (debug) {
	    memcpy(&uid, RTA_DATA(attr), sizeof uid);
            aplog("Route uid 0x%08x\n", uid);
          }
          break;
        }
	case RTA_PREFSRC:
	  if (debug) {
	    aplog("Ignoring RTA_PREFSRC\n");
	  }
	  break;
	case RTA_CACHEINFO:
	  if (debug) {
	    aplog("Ignoring RTA_CACHEINFO\n");
	  }
	  break;
	default:
	  // RTA_UNSPEC, RTA_SRC, RTA_IIF, RTA_METRICS, RTA_MULTIPATH, RTA_FLOW,
	  // RTA_MARK, RTA_MFC_STATS, RTA_VIA, RTA_NEWDST, RTA_PREF, RTA_ENCAP_TYPE,
	  // RTA_ENCAP, RTA_EXPIRES, RTA_PAD, RTA_TTL_PROPAGATE, RTA_IP_PROTO,
	  // RTA_SPORT, RTA_DPORT, RTA_NH_ID
	  aplog("Got unrecognized route attr type %u len %u\n",
		attr->rta_type, attr_len);
	  break;
	}
      }

      // We requested RT_TABLE_MAIN(254), RT_SCOPE_UNIVERSE(0), and RTN_UNICAST
      // so ideally there's no need to explicit check/verify this in the response.
      // However, Linux apparently ignores the filter requests unless
      // NETLINK_GET_STRICT_CHK is enabled.
      // Checking rtm_tos is TBD.
      // rtm_protocol can be RTPROT_DHCP for DHCP but can vary so won't check

      // If this is the default route and for the NIC interface we're using.
      if (RecvStateIsValid(state) && table == RT_TABLE_MAIN &&
	  route_msg->rtm_type == RTN_UNICAST &&
	  route_msg->rtm_scope == RT_SCOPE_UNIVERSE &&
	  route_msg->rtm_dst_len == 0 && route_msg->rtm_src_len == 0 &&
	  have_oif && oif == state->device_sockaddr.sll_ifindex) {
	if (nh->nlmsg_type == RTM_NEWROUTE) {
	  if (have_gateway && gateway != 0 &&
	      (!state->have_router || priority <= state->router_priority)) {
	    if (!state->have_router || memcmp(state->router, &gateway, IP_LEN) != 0) {
	      time_t now = time(NULL);
	      if (state->have_router) {
		aplog("Updated router from %u.%u.%u.%u",
		      state->router[0], state->router[1], state->router[2], state->router[3]);
	      } else {
		aplog("Assigned router");
	      }
	      memcpy(state->router, &gateway, IP_LEN);
	      aplog(" to %u.%u.%u.%u with priority %u at %ld\n",
		    state->router[0], state->router[1], state->router[2], state->router[3],
		    priority, now);
	    } else if (debug) {
	      aplog("Router is still accurate: %08x\n", gateway);
	    }
	    state->have_router = 1;
	    state->router_priority = priority;
	  } else if (debug) {
	    aplog("Ignoring route update: have_gateway=%d priority=%u current priority=%u\n",
		  have_gateway, priority, state->router_priority);
	  }
	} else { // RTM_DELROUTE
	  if (state->have_router &&
	      (!have_gateway || memcmp(state->router, &gateway, IP_LEN) == 0)) {
	    time_t now = time(NULL);
	    aplog("Default router %u.%u.%u.%u deleted at %ld\n",
		  state->router[0], state->router[1], state->router[2], state->router[3], now);
	    state->have_router = 0;
	    memset(state->router, 0, sizeof state->router);
	    state->router_priority = UINT32_MAX;
	    can_ignore = 0;
	  }
	}
      } else if (debug) {
	aplog("Ignoring router update\n");
      }
      break;
    }
    case RTM_DELLINK:
    case RTM_NEWLINK: {
      struct ifinfomsg *link_msg = NULL;
      if (nh->nlmsg_len < NLMSG_LENGTH(sizeof *link_msg)) {
	aplog("Got truncated link message: %u\n", nh->nlmsg_len);
	can_ignore = 0;
	continue;
      }
      link_msg = NLMSG_DATA(nh);
      if (debug) {
	aplog("Got netlink %s link for family %d type %d index %d flags 0x%x change 0x%x\n",
              nh->nlmsg_type == RTM_NEWLINK ? "new" : "del", link_msg->ifi_family,
	      link_msg->ifi_type, link_msg->ifi_index, link_msg->ifi_flags, link_msg->ifi_change);
      }
      
      if (nh->nlmsg_type == RTM_DELLINK) {
	if (!RecvStateIsValid(state) ||
	    link_msg->ifi_index == state->device_sockaddr.sll_ifindex) {
	  aplog("Active interface (if any) lost link\n");
	  can_ignore = 0;
	}
	break;
      }
      // RTM_NEWLINK
      const unsigned needed_flags = IFF_UP | IFF_RUNNING | IFF_BROADCAST;
      if (RecvStateIsValid(state) &&
          link_msg->ifi_index == state->device_sockaddr.sll_ifindex) {
	// Ignore benign flag updates (e.g., IFF_PROMISC).
	if ((link_msg->ifi_flags & needed_flags) != needed_flags) {
	  aplog("Active interface lost link/up flags: 0x%x\n", link_msg->ifi_flags);
	  can_ignore = 0;
	} else if (debug) {
	  aplog("Ignoring flag change in current interface: 0x%x\n", link_msg->ifi_flags);
	}
      } else if (!(link_msg->ifi_flags & IFF_LOOPBACK) &&
                 (link_msg->ifi_flags & needed_flags) == needed_flags) {
	// Link regained on a non-loopback interface that isn't our
	// current interface (if we have one).
	if (!RecvStateIsValid(state)) {
	  aplog("Link regained while not having interface\n");
	  can_ignore = 0;
	} else {
	  // We have an interface, but check if link regained on another
	  // interface that isn't recognized.
	  int all_attr_len = nh->nlmsg_len - NLMSG_LENGTH(sizeof *link_msg);
	  const char *ifname = NULL;
	  for (struct rtattr *attr = IFLA_RTA(link_msg); RTA_OK(attr, all_attr_len);
	       attr = RTA_NEXT(attr, all_attr_len)) {
	    if (attr->rta_type == IFLA_IFNAME) {
	      int attr_len = RTA_PAYLOAD(attr);
	      const char *name = RTA_DATA(attr);
	      if (attr_len > 0 && name[attr_len - 1] == '\0') {
		ifname = name;
	      }
	      break;
	    }
	  }
	  if (!ifname || !IsKnownInterface(state, ifname)) {
	    can_ignore = 0;
	  }
	}
      }
      break;
    }
    default:
      // Other options might include RTM_GETADDR.
      aplog("Got unexpected msg type %u\n", nh->nlmsg_type);
      can_ignore = 0;
    }
  }

  if (debug) {
    aplog("Result of ignore: %d\n", can_ignore);
  }
  return can_ignore;
}

int IsKnownInterface(const RecvState *state, const char *name) {
  for (int i = 0; i < state->num_other_interfaces; ++i) {
    if (strcmp(state->other_interfaces[i], name) == 0) {
      return 1;
    }
  }
  return 0;
}
