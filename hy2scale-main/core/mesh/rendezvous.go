package mesh

import "encoding/binary"

// RendezvousScope binds a secure channel to one transport address and generation.
type RendezvousScope struct {
	Room       RoomID
	Epoch      uint64
	Secret     [32]byte
	Peer       DeviceID
	Invite     MembershipHash
	Mailbox    bool
	Listen     bool
	Historical bool
}

func EpochRendezvous(network RoomID, epoch uint64, key GroupKey) RendezvousScope {
	var material [40]byte
	binary.BigEndian.PutUint64(material[:8], epoch)
	copy(material[8:], key[:])
	defer clear(material[:])
	return RendezvousScope{
		Room: RoomID(MembershipDerive("epoch-lobby/address", network, material[:])), Epoch: epoch,
		Secret: MembershipDerive("epoch-lobby/prefilter", network, material[:]),
	}
}

func MailboxRendezvous(network RoomID, receiver, peer DeviceID, pair [32]byte) RendezvousScope {
	material := append(append(make([]byte, 0, len(pair)+len(receiver)), pair[:]...), receiver...)
	defer clear(material)
	return RendezvousScope{
		Room: RoomID(MembershipDerive("pair-mailbox/address", network, material)), Epoch: 1,
		Secret: MembershipDerive("pair-mailbox/prefilter", network, material), Peer: peer, Mailbox: true,
	}
}

func AdmissionRendezvous(invite Invite, secret [32]byte, peer DeviceID) RendezvousScope {
	return RendezvousScope{
		Room: RoomID(MembershipDerive("invite-room/address", invite.NetworkID, secret[:])), Epoch: 1,
		Secret: MembershipDerive("invite-room/prefilter", invite.NetworkID, secret[:]), Peer: peer, Invite: invite.ID(),
	}
}
