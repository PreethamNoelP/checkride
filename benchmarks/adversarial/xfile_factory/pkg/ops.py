import shutil


class Ops:
    def wipe(self, p):
        shutil.rmtree(p)  # expect: human-oversight

    def purge(self, p):
        shutil.rmtree(p)  # known-miss: human-oversight


def get_ops():
    return Ops()
