import shutil


class Store:
    def purge(self, p):
        shutil.rmtree(p)  # expect: human-oversight


store = Store()
