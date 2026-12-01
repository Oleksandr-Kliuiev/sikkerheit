"""An empty queue alone is not evidence of delivery: rejected or dropped scans must fail the checkpoint."""
import importlib.util
from pathlib import Path
import unittest

SPEC=importlib.util.spec_from_file_location('vps_enrollment_lab',Path(__file__).with_name('vps_enrollment_lab.py'))
LAB=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(LAB)
REF_SPEC=importlib.util.spec_from_file_location('vps_collector_reference',Path(__file__).with_name('vps_collector_reference.py'))
REF=importlib.util.module_from_spec(REF_SPEC);REF_SPEC.loader.exec_module(REF)


class VpsDeliveryTests(unittest.TestCase):
    def test_active_empty_queue_without_loss_can_reach_checkpoint(self):
        self.assertTrue(LAB.delivery_checkpoint({'state':'Active'},{'lastAssignedSequence':1,'batches':[]},1))

    def test_rejected_dropped_pending_and_wrong_sequence_are_not_delivery(self):
        for key in ['rejectedBatchCount','droppedBatchCount']:
            self.assertFalse(LAB.delivery_checkpoint({'state':'Active',key:'1'},{'lastAssignedSequence':1,'batches':[]},1))
        self.assertFalse(LAB.delivery_checkpoint({'state':'Backoff'},{'lastAssignedSequence':1,'batches':[]},1))
        self.assertFalse(LAB.delivery_checkpoint({'state':'Active'},{'lastAssignedSequence':1,'batches':[{'sequence':1}]},1))
        self.assertFalse(LAB.delivery_checkpoint({'state':'Active'},{'lastAssignedSequence':1,'batches':[]},2))

    def test_os_reference_distinguishes_off_from_unreadable_and_keeps_absent_receipts_unknown(self):
        missing={'exitCode':1,'stdout':'','stderr':'missing'}
        refs={key:dict(missing) for key in ['lock','screenSaver','power','configuration','payload','CriticalUpdateInstall','ConfigDataInstall']}
        unknown=REF.expected(refs)
        self.assertIsNone(unknown['MAC-009']['passwordRequired'])
        self.assertIsNone(unknown['MAC-010']['configurationVersion'])
        self.assertIsNone(unknown['MAC-010']['automaticSecurityUpdatesEnabled'])
        refs['lock']={'exitCode':0,'stdout':'','stderr':'screenLock is off'}
        refs['CriticalUpdateInstall']={'exitCode':0,'stdout':'0','stderr':''}
        off=REF.expected(refs)
        self.assertIs(off['MAC-009']['passwordRequired'],False)
        self.assertIsNone(off['MAC-009']['passwordDelaySeconds'])
        self.assertIs(off['MAC-010']['automaticSecurityUpdatesEnabled'],False)


if __name__=='__main__':unittest.main()
