// SPDX-License-Identifier: Apache-2.0
package c6000;

import jdk.jfr.Category;
import jdk.jfr.Description;
import jdk.jfr.Event;
import jdk.jfr.Label;
import jdk.jfr.Name;
import jdk.jfr.StackTrace;

/**
 * One call of {@link C6000DelaySlots#recover}, for the flight recorder. Costs nothing unless a
 * recording is running.
 */
@Name("c6000.DelayWindowPass")
@Label("C6000 Delay-Window Pass")
@Category("C6000")
@Description("One delay-window recovery pass: what it checked, what it repaired, and whether each repair lay near a change since the previous pass")
@StackTrace(false)
final class C6000DelayWindowPassEvent extends Event {
	@Label("Skipped (settled)")
	boolean skipped;

	@Label("Incremental")
	boolean incremental;

	@Label("Confirming full pass")
	boolean atEnd;

	@Label("Repairs incremental passes missed")
	int missed;

	@Label("Instructions in program")
	int instructions;

	@Label("Displacement jumps checked")
	int jumps;

	@Label("Branches checked")
	int candidates;

	@Label("Repairs")
	int repairs;

	@Label("Preempted jumps continued")
	int preempted;

	@Label("Changed addresses since last pass")
	long changedAddresses;

	@Label("Changed ranges")
	int changedRanges;

	@Label("Changes without an address")
	int unplaced;

	@Label("Repairs near a change")
	int near;

	@Label("Repairs far from any change")
	int far;

	@Label("Far repairs")
	String farRepairs;
}
