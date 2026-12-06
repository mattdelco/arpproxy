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

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
// #include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/rtnetlink.h>
#include <net/if_arp.h>
#include <poll.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#include "arpproxy.h"

#include "recvstate.h"
#include "parsenl.h"

#define WAIT_PERIOD 10 /* 10 seconds */
#define WAIT_COUNT   3 /* sent if 3 or more times in 10 seconds */
#define DELAY_PERIOD 10 /* 10 seconds */

// State to track ARP requests for targets
typedef struct IpTarget {
  // IP address of target to proxy for.
  u_int8_t ip[IP_LEN];
  // Timestamps of the most recent ARP requests (ring buffer).
  struct timespec seen[WAIT_COUNT];
  // Next slot to write in 'seen'.
  uint32_t next_seen_index;
  // Number of valid timestamps stored in 'seen' (capped at WAIT_COUNT).
  uint32_t seen_count;
} IpTarget;

// Representation of ARP packet for IPv4 & Ethernet
typedef struct __attribute__((packed)) Arp {
  struct arphdr arp_header;
  uint8_t  sender_mac[MAC_LEN];
  uint8_t  sender_ip[IP_LEN];
  uint8_t  target_mac[MAC_LEN];
  uint8_t  target_ip[IP_LEN];
} Arp;

typedef struct __attribute__((packed)) EthernetFrame {
  struct ethhdr ethernet_header;
  Arp arp;
  uint8_t padding[18];
} EthernetFrame;
static_assert(sizeof(EthernetFrame) == 60, "Ethernet frame must be at least 60 bytes");

// List of machines to proxy ARP
// NOTE: MODIFY THE FOLLOWING TO MATCH THE IP ADDRESS OF
// YOUR SYNOLOGY NAS.
IpTarget targets[] = {
  {{192, 168, 100, 5} /* 192.168.100.5 */},
};

// State for logging
int debug = FORCE_DEBUG;
// File descriptor to log to (default is stdout)
int logfd = STDOUT_FILENO;

void InitSendBuffer(EthernetFrame *send_frame, RecvState *state, Arp *recv_arp, IpTarget *target);
int ScheduleTimer(int timer);
int TimespecWithinRange(struct timespec older, struct timespec newer, time_t max_sec);

int main(int argc, char *argv[]) {
  // command-line parameter count (value of parameters irrelevant):
  // 1 (i.e., no parameters) -> open debug file
  // 2 -> use stdout
  // 3 -> use stdout and debug
  if (argc == 1) {
    logfd = open("/tmp/arpproxy.txt", O_WRONLY | O_CREAT | O_APPEND,
		 S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH);
    if (logfd < 0) {
      printf("Failed to open log file: %d %d\n", logfd, errno);
      logfd = STDOUT_FILENO;
    }
  } else {
    logfd = STDOUT_FILENO;
  }
  debug = argc > 2 || FORCE_DEBUG;

  {
    time_t now = time(NULL);
    aplog("Starting at time %ld\n", now);
  }

  // Construct a buffer for using with netlink.
  struct nlmsghdr buf[8192/sizeof(struct nlmsghdr)] = {0};
  struct iovec iov = {
    .iov_base = buf,
    .iov_len = sizeof buf,
  };
  struct sockaddr_nl recv_addr = {0};
  struct msghdr msg = {
    .msg_name = &recv_addr,
    .msg_namelen = sizeof recv_addr,
    .msg_iov = &iov,
    .msg_iovlen = 1,
    .msg_control = NULL,
    .msg_controllen = 0,
    .msg_flags = 0,
  };

  // State used for receiving and processing received frames.
  RecvState recv_state;
  InitRecvState(&recv_state);

  // Buffer we receive into.
  char recv_frame[ETH_MAXPACKET] = {0};
  uint16_t *recv_proto = (uint16_t *)&(recv_frame[MAC_LEN+MAC_LEN]);
  Arp *recv_arp = (Arp *)&(recv_frame[ETH_HLEN]);

  int status = 0; // used to get status of API calls.

  // If we're in debug mode then list the IPs we'll be proxying for.
  if (debug) {
    for (int i = 0; i < ARRAYSIZE(targets); ++i) {
      IpTarget *target = &(targets[i]);
      aplog("target: %u.%u.%u.%u\n",
	    target->ip[0], target->ip[1], target->ip[2], target->ip[3]);
    }
  }

  int exit_code = EXIT_FAILURE;
  int nl = -1; // netlink socket.
  int timer = -1; // timerfd

  // Create the netlink socket.  This is used to monitor for NIC/route changes
  // and get the default gateway's IP address.
  nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  if (nl < 0) {
    aplog("Failed to get netlink: %d %d\n", nl, errno);
    goto exit;
  }

  {
    struct sockaddr_nl bind_addr = {
      .nl_family = AF_NETLINK,
      .nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_LINK,
    };
    status = bind(nl, (struct sockaddr *) &bind_addr, sizeof bind_addr);
    if (status < 0) {
      aplog("Failed to bind netlink: %d %d\n", status, errno);
      goto exit;
    }
  }

  // Craete a timerfd that's used to defer and delay (and rate-limit) certain actions.
  timer = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
  if (timer < 0) {
    aplog("Failed to create timer: %d %d\n", timer, errno);
    goto exit;
  }  

  // Consgtruct the array we'll use with poll().
  struct pollfd poll_array[] = {
    {.fd = nl, .events = POLLIN},
    {.fd = timer, .events = POLLIN},
    // The receive socket might not be valid so should be placed last in the array.
    {.fd = recv_state.recv_sock, .events = POLLIN},
  };

  // Determine which NIC we'll use, then send a query for the NIC's default gateway.
  if (FindAdapter(&recv_state)) {
    aplog("Failed to find adapter at startup\n");
    // We won't exit but will wait for suitable adapter to appear.
  } else {
    if (SendRouteQuery(nl)) {
      aplog("Failed to send route query\n");
      if (ScheduleTimer(timer)) {
	aplog("Failed to schedule timer\n");
	goto exit;
      }
    }
  }

  // Update which socket we'll want poll() to monitor for incoming frames,
  poll_array[2].fd = recv_state.recv_sock;

  if (debug) {
    aplog("Starting event loop\n");
  }

  for (;;) {
    // We'll typically check all events, but if there's not a NIC then
    // we won't have a receive socket to monitor.
    int num_events = ARRAYSIZE(poll_array);
    if (poll_array[num_events - 1].fd < 0) {
      --num_events;
    }
    for (int i = 0; i < num_events; ++i) {
      poll_array[i].revents = 0;
    }
    if (debug) {
      aplog("Waiting for an event\n");
    }
    int ready = poll(poll_array, num_events, -1 /* infinite wait */);
    if (ready < 0) {
      if (errno == EINTR) {
	continue;
      }
      aplog("Failed to poll: %d %d\n", ready, errno);
      goto exit;
    }
    if (debug) {
      aplog("%d events are ready\n", ready);
    }

    // Track if we just rearmed the timer, and thus ignore any
    // recent firing of the timer.
    int timer_rearmed = 0;

    // If we received a netlink message or error.
    if (poll_array[0].revents & (POLLHUP | POLLNVAL)) {
      aplog("Netlink socket closed/invalid: revents=0x%x\n", poll_array[0].revents);
      goto exit;
    }
    if (poll_array[0].revents & (POLLIN | POLLERR)) {
      int can_ignore = 0;
      if (debug) {
	time_t now = time(NULL);
        aplog("Reading netlink event at %ld\n", now);
      }

      if (poll_array[0].revents & POLLERR) {
	int sock_error = 0;
	socklen_t error_len = sizeof sock_error;
	getsockopt(nl, SOL_SOCKET, SO_ERROR, &sock_error, &error_len);
	aplog("Cleared recv socket error: %d\n", sock_error);
      }
      
      // Receive a message, and if successful also check to see
      // if we can ignore the message.
      msg.msg_namelen = sizeof recv_addr;
      msg.msg_flags = 0;
      ssize_t len = recvmsg(nl, &msg, MSG_DONTWAIT);
      if (len < 0) {
	if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
	  can_ignore = 1;
	} else {
	  aplog("Got error on netlink event wait: %ld %d\n", len, errno);
	}
      } else {
        if (debug) {
          aplog("Got len %ld for netlink event\n", len);
        }
	if (recv_addr.nl_pid != 0) {
	  if (debug) {
	    aplog("Ignoring non-kernel netlink message from pid %u\n",
		  recv_addr.nl_pid);
	  }
	  can_ignore = 1;
	} else if (msg.msg_flags & MSG_TRUNC) {
	  aplog("Netlink message truncated, scheduling refresh\n");
	  can_ignore = 0;
	} else {
	  can_ignore = CheckCanIgnore(&recv_state, &buf[0], len);
	}
      }

      if (can_ignore) {
	if (debug) {
	  aplog("Ignoring netlink event\n");
	}
      } else {
	// If we can't ignore the message, then schedule a timer
	// callback that'll check the new NIC configuration. This is
	// to rate-limit respones for link flaps and also give the
	// OS time to get updated information from DHCP.
	if (ScheduleTimer(timer)) {
	  aplog("Failed to schedule timer\n");
	  goto exit;
	}
	timer_rearmed = 1;
      }
    }

    // The timer fired, so check which NIC to use (except if we just
    // rearmed the timer, then wait for the next firing).
    if (poll_array[1].revents & (POLLERR | POLLHUP | POLLNVAL)) {
      aplog("Timer fd error: revents=0x%x\n", poll_array[1].revents);
      goto exit;
    }
    if (!timer_rearmed && (poll_array[1].revents & POLLIN)) {
      uint64_t firings = 0;
      if (debug) {
	time_t now = time(NULL);
        aplog("Timer event has fired at %ld\n", now);
      }
      ssize_t len = read(timer, &firings, sizeof firings);
      if (len < 0) {
	if (errno == EAGAIN || errno == EINTR) {
	  continue;
	}
        aplog("Failed to read from clock timer: %ld %d\n", len, errno);
        goto exit;
      }
      if (len != sizeof firings) {
        aplog("Read from clock timer got unexpected length: %ld %d\n", len, errno);
        goto exit;
      }
      if (debug) {
	time_t now = time(NULL);
	aplog("At %ld timer has fired %lu time(s)\n", now, firings);
      }
      if (FindAdapter(&recv_state)) {
	time_t now = time(NULL);
	aplog("Failed to find adapter, not exiting (time is %ld)\n", now);
      } else {
	// Now that we've got a NIC send a request to get the default gateway.
	if (SendRouteQuery(nl)) {
	  aplog("Failed to send route query\n");
	  if (ScheduleTimer(timer)) {
	    aplog("Failed to schedule timer\n");
	    goto exit;
	  }
	}
      }
      poll_array[2].fd = recv_state.recv_sock;
      continue; // don't check the socket because it's probably changed
    }

    if (recv_state.recv_sock >= 0 &&
	(poll_array[2].revents & (POLLERR | POLLHUP | POLLNVAL))) {
      int sock_error = 0;
      socklen_t error_len = sizeof sock_error;
      if (getsockopt(recv_state.recv_sock, SOL_SOCKET, SO_ERROR,
		     &sock_error, &error_len) < 0) {
	sock_error = errno;
      }
      aplog("Recv socket error revents=0x%x error=%d, rescheduling adapter scan\n",
	    poll_array[2].revents, sock_error);
      FreeRecvState(&recv_state);
      poll_array[2].fd = -1;
      if (ScheduleTimer(timer)) {
	aplog("Failed to schedule timer\n");
	goto exit;
      }
      continue;
    }

    // Socket may have been closed just after something received.
    if (!(poll_array[2].revents & POLLIN) || recv_state.recv_sock < 0) {
      continue;
    }

    status = recv(recv_state.recv_sock, recv_frame, sizeof recv_frame, 0);
    if (status < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
	continue;
      }
      if (errno == ENETDOWN || errno == ENODEV || errno == ENXIO) {
	aplog("Interface unavailable on recv (%d). Rescheduling scan\n",
	      errno);
	FreeRecvState(&recv_state);
	poll_array[2].fd = -1;
	if (ScheduleTimer(timer)) {
	  goto exit;
	}
	continue;
      }
      aplog("Recv failed: %d %d\n", status, errno);
      break;
    }
    if (debug) {
      aplog("Received frame of length: %d\n", status);
    }

    // If frame isn't ARP then poll for the next frame.
    if (status < ETH_HLEN + sizeof(Arp)) {
      aplog("Packet too short for ARP: %d\n", status);
      continue;
    }
    if (*recv_proto != htons(ETH_P_ARP)) {
      if (debug) {
	aplog("Didn't get arp\n");
      }
      continue;
    }

    if (debug) {
      time_t now = time(NULL);
      aplog("At %ld received arp: type 0x%x proto 0x%x hlen %u plen %u op %u, "
	    "smac %02x:%02x:%02x:%02x:%02x:%02x sip %u.%u.%u.%u "
	    "tmac %02x:%02x:%02x:%02x:%02x:%02x tip %u.%u.%u.%u\n",
	    now,
	    ntohs(recv_arp->arp_header.ar_hrd), ntohs(recv_arp->arp_header.ar_pro),
	    recv_arp->arp_header.ar_hln, recv_arp->arp_header.ar_pln,
	    ntohs(recv_arp->arp_header.ar_op),
	    recv_arp->sender_mac[0], recv_arp->sender_mac[1], recv_arp->sender_mac[2],
	    recv_arp->sender_mac[3], recv_arp->sender_mac[4], recv_arp->sender_mac[5],
	    recv_arp->sender_ip[0], recv_arp->sender_ip[1],
	    recv_arp->sender_ip[2], recv_arp->sender_ip[3],
	    recv_arp->target_mac[0], recv_arp->target_mac[1], recv_arp->target_mac[2],
	    recv_arp->target_mac[3], recv_arp->target_mac[4], recv_arp->target_mac[5],
	    recv_arp->target_ip[0], recv_arp->target_ip[1],
	    recv_arp->target_ip[2], recv_arp->target_ip[3]);
    }

    // Verify ARP is for Ethernet and IPv4.
    if (recv_arp->arp_header.ar_hrd != htons(ARPHRD_ETHER) || recv_arp->arp_header.ar_pro != htons(ETH_P_IP) ||
        recv_arp->arp_header.ar_hln != MAC_LEN || recv_arp->arp_header.ar_pln != IP_LEN) {
      aplog("Not an Ethernet ARP: type %u proto %u hlen %u plen %u\n", ntohs(recv_arp->arp_header.ar_hrd),
	    ntohs(recv_arp->arp_header.ar_pro), recv_arp->arp_header.ar_hln, recv_arp->arp_header.ar_pln);
      continue;
    }

    // Verify this is an ARP request.
    if (recv_arp->arp_header.ar_op != htons(ARPOP_REQUEST)) {
      if (debug) {
        aplog("Not an arp request: %u\n", ntohs(recv_arp->arp_header.ar_op));
      }
      continue;
    } 

    // Only process ARPs that come from the known default gateway.
    if (!recv_state.have_router ||
	memcmp(recv_state.router, recv_arp->sender_ip, IP_LEN)) {
      if (debug) {
        aplog("ARP didn't match a router\n");
      }
      continue;
    }

    // Check if the ARP is for one of the targets we're configured to proxy for.
    int target_count = 0;
    for (int i = 0; i < ARRAYSIZE(targets) && target_count == 0; ++i) {
      IpTarget *target = &(targets[i]);
      uint8_t zeros[MAC_LEN] = {0};
      if (memcmp(zeros, recv_arp->target_mac, sizeof zeros) != 0 ||
          memcmp(target->ip, recv_arp->target_ip, IP_LEN) != 0)	{
	continue;
      }

      // We'll only respond if there's been multiple attempts to ARP the
      // target in a limited duration of time.
      ++target_count;
      struct timespec monotonic_now;
      if (clock_gettime(CLOCK_MONOTONIC, &monotonic_now) < 0) {
	aplog("clock_gettime(CLOCK_MONOTONIC) failed: %d\n", errno);
	goto exit;
      }
      target->seen[target->next_seen_index] = monotonic_now;
      target->next_seen_index = (target->next_seen_index + 1) % WAIT_COUNT;
      if (target->seen_count < WAIT_COUNT) {
	++target->seen_count;
      }
      uint32_t in_window = 0;
      // Rather than scan all the entries we can check if the ring is full
      // and the oldest entry is within the range.
      if (target->seen_count == WAIT_COUNT &&
	  TimespecWithinRange(target->seen[target->next_seen_index],
			      monotonic_now, WAIT_PERIOD)) {
	in_window = WAIT_COUNT;
      } else {
	for (uint32_t j = 0; j < target->seen_count; ++j) {
	  if (TimespecWithinRange(target->seen[j], monotonic_now, WAIT_PERIOD)) {
	    ++in_window;
	  }
	}
      }

      time_t now = time(NULL);
      if (in_window < WAIT_COUNT) {
	 aplog("Request for %u.%u.%u.%u only seen %u time(s) in %u seconds so far (time is %ld)\n",
              target->ip[0], target->ip[1], target->ip[2], target->ip[3],
              in_window, WAIT_PERIOD, now);
        continue;
      }

      // Sufficient ARP queries have been seen, so send a reply.
      aplog("Request for %u.%u.%u.%u seen %u time(s) in %u seconds so sending reply (time is %ld)\n",
            target->ip[0], target->ip[1], target->ip[2], target->ip[3],
            in_window, WAIT_PERIOD, now);
      target->next_seen_index = 0;
      target->seen_count = 0;

      EthernetFrame send_frame;
      InitSendBuffer(&send_frame, &recv_state, recv_arp, target);

      if (debug) {
	aplog("Sender result: arp type 0x%x proto 0x%x hlen %u plen %u op %u, "
	      "smac %02x:%02x:%02x:%02x:%02x:%02x sip %u.%u.%u.%u "
	      "tmac %02x:%02x:%02x:%02x:%02x:%02x tip %u.%u.%u.%u\n",
	      ntohs(send_frame.arp.arp_header.ar_hrd), ntohs(send_frame.arp.arp_header.ar_pro),
	      send_frame.arp.arp_header.ar_hln, send_frame.arp.arp_header.ar_pln,
	      ntohs(send_frame.arp.arp_header.ar_op),
	      send_frame.arp.sender_mac[0], send_frame.arp.sender_mac[1],
	      send_frame.arp.sender_mac[2], send_frame.arp.sender_mac[3],
	      send_frame.arp.sender_mac[4], send_frame.arp.sender_mac[5],
	      send_frame.arp.sender_ip[0], send_frame.arp.sender_ip[1],
	      send_frame.arp.sender_ip[2], send_frame.arp.sender_ip[3],
	      send_frame.arp.target_mac[0], send_frame.arp.target_mac[1],
	      send_frame.arp.target_mac[2], send_frame.arp.target_mac[3],
	      send_frame.arp.target_mac[4], send_frame.arp.target_mac[5],
	      send_frame.arp.target_ip[0], send_frame.arp.target_ip[1],
	      send_frame.arp.target_ip[2], send_frame.arp.target_ip[3]);
      }
#if DISABLE_SEND
      int send_result = MAX(ETH_HLEN + sizeof(Arp), 60);
      aplog("sendto() DISABLED, so not actually sent\n");
#else
      int send_result = sendto(recv_state.recv_sock, &send_frame,
			       sizeof send_frame,
                               0, (struct sockaddr *) &(recv_state.device_sockaddr),
                               sizeof recv_state.device_sockaddr);
#endif
      if (send_result <= 0) {
	aplog("sendto() failed: %d %d\n", send_result, errno);
      } else {
	time_t now = time(NULL);
	if (debug) {
	  aplog("Sent reply at %ld: dst %02x:%02x:%02x:%02x:%02x:%02x "
		"src %02x:%02x:%02x:%02x:%02x:%02x ethproto 0x%04x "
		"arp type 0x%x proto 0x%x hlen %u plen %u op %u, "
		"smac %02x:%02x:%02x:%02x:%02x:%02x sip %u.%u.%u.%u "
		"tmac %02x:%02x:%02x:%02x:%02x:%02x tip %u.%u.%u.%u\n",
		now,
		send_frame.ethernet_header.h_dest[0],
		send_frame.ethernet_header.h_dest[1],
		send_frame.ethernet_header.h_dest[2],
		send_frame.ethernet_header.h_dest[3],
		send_frame.ethernet_header.h_dest[4],
		send_frame.ethernet_header.h_dest[5],
		send_frame.ethernet_header.h_source[0],
		send_frame.ethernet_header.h_source[1],
		send_frame.ethernet_header.h_source[2],
		send_frame.ethernet_header.h_source[3],
		send_frame.ethernet_header.h_source[4],
		send_frame.ethernet_header.h_source[5],
		ntohs(send_frame.ethernet_header.h_proto),
		ntohs(send_frame.arp.arp_header.ar_hrd),
		ntohs(send_frame.arp.arp_header.ar_pro),
		send_frame.arp.arp_header.ar_hln,
		send_frame.arp.arp_header.ar_pln,
		ntohs(send_frame.arp.arp_header.ar_op),
		send_frame.arp.sender_mac[0], send_frame.arp.sender_mac[1],
		send_frame.arp.sender_mac[2], send_frame.arp.sender_mac[3],
		send_frame.arp.sender_mac[4], send_frame.arp.sender_mac[5],
		send_frame.arp.sender_ip[0], send_frame.arp.sender_ip[1],
		send_frame.arp.sender_ip[2], send_frame.arp.sender_ip[3],
		send_frame.arp.target_mac[0], send_frame.arp.target_mac[1],
		send_frame.arp.target_mac[2], send_frame.arp.target_mac[3],
		send_frame.arp.target_mac[4], send_frame.arp.target_mac[5],
		send_frame.arp.target_ip[0], send_frame.arp.target_ip[1],
		send_frame.arp.target_ip[2], send_frame.arp.target_ip[3]);
	} else {
	  aplog("Successfully sent arp reply for %u.%u.%u.%u to %u.%u.%u.%u at %ld\n",
		send_frame.arp.sender_ip[0], send_frame.arp.sender_ip[1],
                send_frame.arp.sender_ip[2], send_frame.arp.sender_ip[3],
		send_frame.arp.target_ip[0], send_frame.arp.target_ip[1],
                send_frame.arp.target_ip[2], send_frame.arp.target_ip[3],
		now);
	}
      }
    }
    if (target_count < 1) {
      if (debug) {
	aplog("ARP didn't match a target\n");
      }
      continue;
    }
    if (debug) {
      aplog("ARP matched a router and a target\n");
    }
  }

exit:

  {
    time_t now = time(NULL);
    aplog("Exiting at time %ld\n", now);
  }
  
  FreeRecvState(&recv_state);
  if (nl >= 0) {
    close(nl);
  }
  if (timer >= 0) {
    close(timer);
  }
  return exit_code;
}

// Inits the send buffer with a ARP frame
void InitSendBuffer(EthernetFrame *send_frame, RecvState *state, Arp *recv_arp, IpTarget *target) {
  // Ethernet header
  memcpy(&(send_frame->ethernet_header.h_dest), recv_arp->sender_mac, sizeof recv_arp->sender_mac);
  memcpy(&(send_frame->ethernet_header.h_source), &(state->local_mac), sizeof state->local_mac);
  send_frame->ethernet_header.h_proto = htons(ETH_P_ARP);
  // ARP header
  send_frame->arp.arp_header.ar_hrd = htons(ARPHRD_ETHER);
  send_frame->arp.arp_header.ar_pro = htons(ETH_P_IP);
  send_frame->arp.arp_header.ar_hln = MAC_LEN;
  send_frame->arp.arp_header.ar_pln = IP_LEN;
  send_frame->arp.arp_header.ar_op = htons(ARPOP_REPLY);
  memset(&(send_frame->arp.sender_mac), 0xFF, sizeof send_frame->arp.sender_mac);
  memcpy(&(send_frame->arp.sender_ip), target->ip, sizeof send_frame->arp.sender_ip);
  memcpy(&(send_frame->arp.target_mac), recv_arp->sender_mac, sizeof send_frame->arp.target_mac);
  memcpy(&(send_frame->arp.target_ip), recv_arp->sender_ip, sizeof send_frame->arp.target_ip);
  // Padding
  memset(&(send_frame->padding[0]), 0, sizeof send_frame->padding);
}

int ScheduleTimer(int timer) {
  struct itimerspec delay = {.it_value = {.tv_sec = DELAY_PERIOD}};
  int result = timerfd_settime(timer, 0, &delay, NULL);
  if (result < 0) {
    aplog("Failed to schedule timer: %d %d\n", result, errno);
    return 1;
  }
  if (debug) {
    time_t now = time(NULL);
    aplog("Scheduled timer at %ld\n", now);
  }
  return 0;
}

int TimespecWithinRange(struct timespec older, struct timespec newer, time_t max_sec) {
  time_t delta_sec = newer.tv_sec - older.tv_sec;
  long delta_nsec = newer.tv_nsec - older.tv_nsec;
  if (delta_nsec < 0) {
    --delta_sec;
    delta_nsec += 1000000000L;
  }
  return delta_sec < max_sec || (delta_sec == max_sec && delta_nsec == 0);
}

void aplog(const char *restrict format, ...) {
  va_list va;
  va_start(va, format);
  vdprintf(logfd, format, va);
  va_end(va);
  if (debug) {
    fsync(logfd);
  }
}
