Issue 1: i meant to say april 15, bot August 15. Please make that change.

Issue 2: Mention that address.py needs to be the first thing that is implemented, and add a dummy definition and a comment saying that it needs to be changed. do not give them an example. I have gone and removed the imports from model.py, they shouldnt be there.

Issue 3: We can jyust remove this test entirely. The address and auth key do not need to be a fixed length, as we are letting the students define them.

Issue 4: The top-level functions I belive are from an older implementation. PLease check to ensure that none of the project infrastructure relies on any of these including the top level keygen. If it is safe to remove this entire block of functions frm crypto_utils.py then do so. Otherwise do nothing and let's discuss an approach further.

Issue 5: i have removed the address and authkey from models.py. This should remedy the confusion, but please double check.

Issue 6: Is there a reason why this needs to be defined as a subclass? Why can't transaction.py just contain the one and only definition of the transaction class? If this is a viable fix that clears the confusion, please do it (and propogate the change to the tests, spec, solution, and stubs). Otherwise, do nothing and let's dicuss an approach further.

Issue 7: We should remove the O(1) requirement from explicitly being stated in the spec or the stub. Just mention that it should be efficient. The students will have to pick their own efficient implementation, and we will grade it to see if it is O(1) or not.

Issue 8: Your submitted remedy is fine. We should add address and authkey to the tuple. 

Issue 9: you can add this clarifying information

Issue 10: We can export the constants frm crypto_utils,py

Issue 11: please correct this docstring along with any other incorrect docstrings

Issue 12: I belive i have done away with address and authkey in models.py, and have requested you in issue 2 to instead add a dummy definition directly in address.py

Issue 13: I do want the students to be able to make the mistake. keep it as is.