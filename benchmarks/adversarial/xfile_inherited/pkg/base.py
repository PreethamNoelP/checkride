import shutil


class Base:
    def _wipe(self, p):
        shutil.rmtree(p)  # expect: human-oversight
