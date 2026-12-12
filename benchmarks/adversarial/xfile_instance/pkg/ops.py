import shutil


class Ops:
    def wipe(self, p):
        shutil.rmtree(p)  # expect: human-oversight
