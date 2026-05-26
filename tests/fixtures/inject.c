// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Test fixture: a shared library with nothing in it, standing in for code
 * loaded into a game. The tests load copies of it in three ways.
 */
int lac_test_injected(void)
{
	return 42;
}
